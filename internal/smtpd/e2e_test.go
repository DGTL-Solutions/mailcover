package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/smtp"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/relay"
	"github.com/DGTL-Solutions/mailcover/internal/store"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
	"github.com/DGTL-Solutions/mailcover/internal/tlsutil"
)

// ---------- Test PKI ----------

// ---------- Fake target (e.g. Gmail) ----------

// ---------- Setup ----------

type rig struct {
	addr  string
	mx    *testutil.FakeMX
	alias string
	dir   string
	key   []byte
	srv   *Server
	l     *ipListener
}

func setup(t *testing.T, mx *testutil.FakeMX, opts ...func(*Server)) *rig {
	t.Helper()
	pool, leaf := testutil.PKI(t, "mx.target.test")
	mx.Cert = leaf
	mx.Start(t)

	db, key := testutil.NewTestDB(t)
	dir := db.Dir
	alias, err := db.AdminAlias(key, "secret@target.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := tlsutil.WriteSelfSigned(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), "mx.mailcover.test"); err != nil {
		t.Fatal(err)
	}
	cert, _ := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))

	relay := relay.NewRelay("mx.mailcover.test", "mailcover.test", nil)
	relay.STS = nil
	relay.RootCAs = pool
	relay.Timeout = 10 * time.Second
	relay.LookupMX = func(ctx context.Context, d string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx.target.test.", Pref: 10}}, nil
	}
	relay.Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, mx.Addr)
	}
	srv := &Server{
		Hostname: "mx.mailcover.test", Domain: "mailcover.test", MaxSize: 1 << 20,
		TLS:   &tls.Config{Certificates: []tls.Certificate{cert}},
		Relay: relay,
		DB:    db,
		Codes: limits.NewCodes(),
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

const message = "From: Amazon <shop@amazon.example>\r\n" +
	"To: x\r\n" +
	"Subject: =?UTF-8?Q?Ihre_Bestellung_f=C3=BCr_Gr=C3=BC=C3=9Fe?=\r\n" +
	"DKIM-Signature: v=1; a=rsa-sha256; d=amazon.example; s=s; b=AAAA\r\n" +
	"\r\n" +
	"Hello, äöü.\r\n" +
	".Line with a leading dot\r\n"

// ---------- Tests ----------

func TestForwardUnchanged(t *testing.T) {
	r := setup(t, &testutil.FakeMX{})
	c := testutil.DialTLS(t, r.addr)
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

	r.mx.Mu.Lock()
	defer r.mx.Mu.Unlock()
	if !strings.Contains(r.mx.To, "secret@target.test") {
		t.Fatalf("wrong target: %q", r.mx.To)
	}
	if !strings.HasPrefix(r.mx.From, "<b-") || !strings.Contains(r.mx.From, "@mailcover.test>") {
		t.Fatalf("envelope sender: %q", r.mx.From)
	}
	// Content bit-identical (except line endings, which SMTP normalizes anyway), only the alias and stop lines are added at the top
	want := "X-Mailcover-Alias: " + r.alias + "@mailcover.test\n" +
		"X-Mailcover-Stop: <mailto:stop-" + r.alias + "@mailcover.test?subject=mailcover%20stop%20" + r.alias + ">\n" +
		strings.ReplaceAll(message, "\r\n", "\n")
	if r.mx.Body != want {
		t.Fatalf("mail changed:\n%q\n%q", r.mx.Body, want)
	}
}

func TestRequiresTLS(t *testing.T) {
	r := setup(t, &testutil.FakeMX{})
	c, _ := smtp.Dial(r.addr)
	c.Hello("x")
	if err := c.Mail("a@b.example"); testutil.SMTPCode(err) != 530 {
		t.Fatalf("without TLS: %v", err)
	}
}

func TestUnknownAlias(t *testing.T) {
	r := setup(t, &testutil.FakeMX{})
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	if err := c.Rcpt(store.NewAliasLocal() + "@mailcover.test"); testutil.SMTPCode(err) != 550 {
		t.Fatalf("made up: %v", err)
	}
	if err := c.Rcpt("info@mailcover.test"); testutil.SMTPCode(err) != 550 {
		t.Fatalf("info@: %v", err)
	}
	if err := c.Rcpt("x@foreign.example"); testutil.SMTPCode(err) != 550 {
		t.Fatalf("relay: %v", err)
	}
}

func TestOneRecipientPerTransaction(t *testing.T) {
	r := setup(t, &testutil.FakeMX{})
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt(r.alias + "@mailcover.test"); testutil.SMTPCode(err) != 452 {
		t.Fatalf("second recipient: %v", err)
	}
}

func TestTargetRejectsWithoutLeak(t *testing.T) {
	r := setup(t, &testutil.FakeMX{RejectRcpt: true})
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, message)
	err := w.Close()
	if testutil.SMTPCode(err) != 550 {
		t.Fatalf("expected 550, got %v", err)
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "target") {
		t.Fatalf("reply reveals the target: %v", err)
	}
}

func TestTargetWithoutTLSIsDeferred(t *testing.T) {
	r := setup(t, &testutil.FakeMX{NoTLS: true})
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, message)
	if err := w.Close(); testutil.SMTPCode(err) != 451 {
		t.Fatalf("target without TLS: expected 451, got %v", err)
	}
	if r.mx.Got != 0 {
		t.Fatal("mail went out in plaintext")
	}
}

func TestTargetDownIsDeferred(t *testing.T) {
	mx := &testutil.FakeMX{}
	r := setup(t, mx)
	mx.Addr = "127.0.0.1:1" // nothing listens
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, message)
	if err := w.Close(); testutil.SMTPCode(err) != 451 {
		t.Fatalf("target gone: expected 451, got %v", err)
	}
}

func TestBounceSinkAccepted(t *testing.T) {
	r := setup(t, &testutil.FakeMX{})
	c := testutil.DialTLS(t, r.addr)
	c.Mail("")
	if err := c.Rcpt("b-abcdefghijkl@mailcover.test"); err != nil {
		t.Fatal(err)
	}
	w, _ := c.Data()
	io.WriteString(w, "Subject: bounce\r\n\r\ndiscard it\r\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if r.mx.Got != 0 {
		t.Fatal("bounce was forwarded")
	}
}

func TestTooBig(t *testing.T) {
	r := setup(t, &testutil.FakeMX{})
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, _ := c.Data()
	io.WriteString(w, "Subject: big\r\n\r\n"+strings.Repeat("x", 2<<20)+"\r\n")
	if err := w.Close(); testutil.SMTPCode(err) != 552 {
		t.Fatalf("too big: %v", err)
	}
	// The session must still be usable afterwards
	if err := c.Reset(); err != nil {
		t.Fatalf("session broken: %v", err)
	}
}

func TestTableReloadAfterCLI(t *testing.T) {
	r := setup(t, &testutil.FakeMX{})
	// A second process (the CLI) writes to the same file
	cli, err := store.OpenDB(r.dir)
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
		c := testutil.DialTLS(t, r.addr)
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
	p := &relay.STSPolicy{Enforce: true, MX: []string{"*.mail.example.com", "mx.example.org"}}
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
	db, key := testutil.NewTestDB(t)
	alias, _ := db.AdminAlias(key, "x@example.org", "")
	alias2, _ := db.AdminAlias(key, "x@example.org", "")
	s := &Server{Domain: "mailcover.test", PerHour: 3, DB: db, Codes: limits.NewCodes()}
	s.init()
	deliver := func(a string) { s.hourly.Add("a:"+a+"@mailcover.test", 1) }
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
