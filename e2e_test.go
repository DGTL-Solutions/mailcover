package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/smtp"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- Test PKI ----------

func testPKI(t *testing.T, host string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, caKey)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

// ---------- Fake target (e.g. Gmail) ----------

type fakeMX struct {
	addr       string
	cert       tls.Certificate
	noTLS      bool
	rejectRcpt bool
	mu         sync.Mutex
	from, to   string
	body       string
	got        int
}

func (f *fakeMX) start(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f.addr = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.handle(c)
		}
	}()
}

func (f *fakeMX) handle(c net.Conn) {
	defer c.Close()
	tp := textproto.NewConn(c)
	tp.PrintfLine("220 mx.target.test ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			if f.noTLS {
				tp.PrintfLine("250-mx.target.test\r\n250 8BITMIME")
			} else {
				tp.PrintfLine("250-mx.target.test\r\n250-8BITMIME\r\n250 STARTTLS")
			}
		case up == "STARTTLS":
			tp.PrintfLine("220 go")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			c = tc
			tp = textproto.NewConn(tc)
		case strings.HasPrefix(up, "MAIL FROM:"):
			f.mu.Lock()
			f.from = line[10:]
			f.mu.Unlock()
			tp.PrintfLine("250 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			if f.rejectRcpt {
				tp.PrintfLine("550 5.1.1 secret@target.test does not exist")
				continue
			}
			f.mu.Lock()
			f.to = line[8:]
			f.mu.Unlock()
			tp.PrintfLine("250 ok")
		case up == "DATA":
			tp.PrintfLine("354 go")
			b, _ := io.ReadAll(tp.DotReader())
			f.mu.Lock()
			f.body = string(b)
			f.got++
			f.mu.Unlock()
			tp.PrintfLine("250 queued")
		case up == "QUIT":
			tp.PrintfLine("221 bye")
			return
		default:
			tp.PrintfLine("250 ok")
		}
	}
}

// ---------- Setup ----------

type rig struct {
	addr  string
	mx    *fakeMX
	alias string
	dir   string
	key   []byte
	srv   *Server
	l     *ipListener
}

func setup(t *testing.T, mx *fakeMX, opts ...func(*Server)) *rig {
	t.Helper()
	pool, leaf := testPKI(t, "mx.target.test")
	mx.cert = leaf
	mx.start(t)

	db, key := newTestDB(t)
	dir := db.dir
	alias, err := db.AdminAlias(key, "secret@target.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSelfSigned(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), "mx.mailcover.test"); err != nil {
		t.Fatal(err)
	}
	cert, _ := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))

	relay := NewRelay("mx.mailcover.test", "mailcover.test", nil)
	relay.STS = nil
	relay.RootCAs = pool
	relay.Timeout = 10 * time.Second
	relay.LookupMX = func(ctx context.Context, d string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx.target.test.", Pref: 10}}, nil
	}
	relay.Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, mx.addr)
	}
	srv := &Server{
		Hostname: "mx.mailcover.test", Domain: "mailcover.test", MaxSize: 1 << 20,
		TLS:   &tls.Config{Certificates: []tls.Certificate{cert}},
		Relay: relay,
		DB:    db,
		Codes: NewCodes(),
	}
	for _, o := range opts {
		o(srv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.WatchDB(ctx) // reloads as in production
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &ipListener{Listener: raw}
	t.Cleanup(func() { l.Close() })
	go srv.Serve(l)
	return &rig{addr: l.Addr().String(), mx: mx, alias: alias, dir: dir, key: key, srv: srv, l: l}
}

func dialTLS(t *testing.T, addr string) *smtp.Client {
	t.Helper()
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Hello("sender.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatal(err)
	}
	return c
}

func code(err error) int {
	var tp *textproto.Error
	if errors.As(err, &tp) {
		return tp.Code
	}
	return 0
}

const message = "From: Amazon <shop@amazon.example>\r\n" +
	"To: x\r\n" +
	"Subject: =?UTF-8?Q?Ihre_Bestellung_f=C3=BCr_Gr=C3=BC=C3=9Fe?=\r\n" +
	"DKIM-Signature: v=1; a=rsa-sha256; d=amazon.example; s=s; b=AAAA\r\n" +
	"\r\n" +
	"Hello, äöü.\r\n" +
	".Line with a leading dot\r\n"

// ---------- Tests ----------

func TestForwardUnchanged(t *testing.T) {
	r := setup(t, &fakeMX{})
	c := dialTLS(t, r.addr)
	if err := c.Mail("shop@amazon.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
		t.Fatal(err)
	}
	w, _ := c.Data()
	io.WriteString(w, message)
	if err := w.Close(); err != nil {
		t.Fatalf("DATA: %v", err)
	}
	c.Quit()

	r.mx.mu.Lock()
	defer r.mx.mu.Unlock()
	if !strings.Contains(r.mx.to, "secret@target.test") {
		t.Fatalf("wrong target: %q", r.mx.to)
	}
	if !strings.HasPrefix(r.mx.from, "<b-") || !strings.Contains(r.mx.from, "@mailcover.test>") {
		t.Fatalf("envelope sender: %q", r.mx.from)
	}
	// Content bit-identical (except line endings, which SMTP normalizes anyway), only the alias and stop lines are added at the top
	want := "X-Mailcover-Alias: " + r.alias + "@mailcover.test\n" +
		"X-Mailcover-Stop: <mailto:stop-" + r.alias + "@mailcover.test?subject=mailcover%20stop%20" + r.alias + ">\n" +
		strings.ReplaceAll(message, "\r\n", "\n")
	if r.mx.body != want {
		t.Fatalf("mail changed:\n%q\n%q", r.mx.body, want)
	}
}

func TestRequiresTLS(t *testing.T) {
	r := setup(t, &fakeMX{})
	c, _ := smtp.Dial(r.addr)
	c.Hello("x")
	if err := c.Mail("a@b.example"); code(err) != 530 {
		t.Fatalf("without TLS: %v", err)
	}
}

func TestUnknownAlias(t *testing.T) {
	r := setup(t, &fakeMX{})
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	if err := c.Rcpt(newAliasLocal() + "@mailcover.test"); code(err) != 550 {
		t.Fatalf("made up: %v", err)
	}
	if err := c.Rcpt("info@mailcover.test"); code(err) != 550 {
		t.Fatalf("info@: %v", err)
	}
	if err := c.Rcpt("x@foreign.example"); code(err) != 550 {
		t.Fatalf("relay: %v", err)
	}
}

func TestOneRecipientPerTransaction(t *testing.T) {
	r := setup(t, &fakeMX{})
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt(r.alias + "@mailcover.test"); code(err) != 452 {
		t.Fatalf("second recipient: %v", err)
	}
}

func TestTargetRejectsWithoutLeak(t *testing.T) {
	r := setup(t, &fakeMX{rejectRcpt: true})
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, message)
	err := w.Close()
	if code(err) != 550 {
		t.Fatalf("expected 550, got %v", err)
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "target") {
		t.Fatalf("reply reveals the target: %v", err)
	}
}

func TestTargetWithoutTLSIsDeferred(t *testing.T) {
	r := setup(t, &fakeMX{noTLS: true})
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, message)
	if err := w.Close(); code(err) != 451 {
		t.Fatalf("target without TLS: expected 451, got %v", err)
	}
	if r.mx.got != 0 {
		t.Fatal("mail went out in plaintext")
	}
}

func TestTargetDownIsDeferred(t *testing.T) {
	mx := &fakeMX{}
	r := setup(t, mx)
	mx.addr = "127.0.0.1:1" // nothing listens
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, message)
	if err := w.Close(); code(err) != 451 {
		t.Fatalf("target gone: expected 451, got %v", err)
	}
}

func TestBounceSinkAccepted(t *testing.T) {
	r := setup(t, &fakeMX{})
	c := dialTLS(t, r.addr)
	c.Mail("")
	if err := c.Rcpt("b-abcdefghijkl@mailcover.test"); err != nil {
		t.Fatal(err)
	}
	w, _ := c.Data()
	io.WriteString(w, "Subject: bounce\r\n\r\ndiscard it\r\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if r.mx.got != 0 {
		t.Fatal("bounce was forwarded")
	}
}

func TestTooBig(t *testing.T) {
	r := setup(t, &fakeMX{})
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, "Subject: big\r\n\r\n"+strings.Repeat("x", 2<<20)+"\r\n")
	if err := w.Close(); code(err) != 552 {
		t.Fatalf("too big: %v", err)
	}
	// The session must still be usable afterwards
	if err := c.Reset(); err != nil {
		t.Fatalf("session broken: %v", err)
	}
}

func TestTableReloadAfterCLI(t *testing.T) {
	r := setup(t, &fakeMX{})
	// A second process (the CLI) writes to the same file
	cli, err := OpenDB(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	alias2, err := cli.AdminAlias(r.key, "two@target.test", "")
	if err != nil {
		t.Fatal(err)
	}
	// The running server must accept the new alias without a restart
	deadline := time.Now().Add(5 * time.Second)
	for {
		c := dialTLS(t, r.addr)
		c.Mail("a@b.example")
		err := c.Rcpt(alias2 + "@mailcover.test")
		c.Close()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("new alias not active after 5 s: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestSTSMatch(t *testing.T) {
	p := &STSPolicy{Enforce: true, MX: []string{"*.mail.example.com", "mx.example.org"}}
	for host, want := range map[string]bool{
		"a.mail.example.com": true, "b.a.mail.example.com": false, "mail.example.com": false,
		"mx.example.org": true, "evil.example.org": false,
	} {
		if p.Match(host) != want {
			t.Errorf("%s: expected %v", host, want)
		}
	}
}

func TestRateLimit(t *testing.T) {
	db, key := newTestDB(t)
	alias, _ := db.AdminAlias(key, "x@example.org", "")
	alias2, _ := db.AdminAlias(key, "x@example.org", "")
	s := &Server{Domain: "mailcover.test", PerHour: 3, DB: db, Codes: NewCodes()}
	s.init()
	deliver := func(a string) { s.hourly.add("a:"+a+"@mailcover.test", 1) }
	for i := 0; i < 3; i++ {
		if _, _, _, _, _, ok := s.route(alias + "@mailcover.test"); !ok {
			t.Fatalf("mail %d rejected", i+1)
		}
		if _, _, _, _, _, ok := s.route(alias + "@mailcover.test"); !ok {
			t.Fatal("RCPT without delivery must not count")
		}
		deliver(alias)
	}
	if code, _, _, _, _, ok := s.route(alias + "@mailcover.test"); ok || code != 451 {
		t.Fatalf("mail 4: ok=%v code=%d, expected 451", ok, code)
	}
	// The limit is per alias: another alias with the same target stays open
	if _, _, _, _, _, ok := s.route(alias2 + "@mailcover.test"); !ok {
		t.Fatal("second alias rejected")
	}
}

func TestReadData(t *testing.T) {
	for _, c := range []struct {
		in, want, rest string
		bare           bool
	}{
		{"a\r\nb\r\n.\r\nQUIT\r\n", "a\nb\n", "QUIT\r\n", false},
		{"..x\r\n.\r\n", ".x\n", "", false},                            // dot-stuffing
		{"a\n.\nMAIL FROM:<x>\r\n.\r\n", "", "", true},                 // bare LF ends nothing
		{"a\r\n.\nRCPT\r\n.\r\n", "", "", true},                        // nor does "." with bare LF
		{"a\r.\rRCPT\r\n.\r\n", "", "", true},                          // bare CR
		{"a\n.\r\nRCPT TO:<x>\r\n.\r\nNOOP\r\n", "", "NOOP\r\n", true}, // no end after bare LF
	} {
		var out bytes.Buffer
		br := bufio.NewReader(strings.NewReader(c.in))
		bare, err := readData(br, &out)
		rest, _ := io.ReadAll(br)
		if err != nil || bare != c.bare || string(rest) != c.rest || (!c.bare && out.String() != c.want) {
			t.Errorf("%q: bare=%v err=%v out=%q rest=%q", c.in, bare, err, out.String(), rest)
		}
	}
}
