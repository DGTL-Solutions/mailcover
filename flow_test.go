package main

// Der ganze Weg eines neuen Nutzers: SSH-Schlüssel, Gutschein kaufen, zahlen (zwei falsche Wallets),
// einlösen, Adresse per DKIM-signierter Mail bestätigen, Alias anlegen, Mail weiterleiten, löschen,
// zweites Gerät, Admin-Gutschein, stop-Adresse.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const testXMR = "52jzuBBUMty3xPL3JsQxGP74LDuV6E1LS8Zda1PbdqQjGzFmH6N9ep9McbFKMALujVT9S5mKpbEgC5VPhfoAiVj8LdAqbp6"

type flow struct {
	t        *testing.T
	db       *DB
	key      []byte
	sshAddr  string
	smtpAddr string
	mx       *fakeMX
	wallets  [2]*fakeWallet
	payer    *Pay
	adminKey ed25519.PrivateKey
	boxes    *Boxes
	dnsDown  atomic.Bool // TXT-Abfragen laufen in eine Zeitüberschreitung
}

func newFlow(t *testing.T) *flow {
	t.Helper()
	db, key := newTestDB(t)
	f := &flow{t: t, db: db, key: key, mx: &fakeMX{}}
	pool, leaf := testPKI(t, "mx.target.test")
	f.mx.cert = leaf
	f.mx.start(t)

	var ws [2]*Wallet
	for i := range ws {
		f.wallets[i], ws[i] = newFakeWallet(t)
		f.wallets[i].height = 1000
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.adminKey = priv
	prices, _ := ParsePrices("20:0.015,100:0.045,pull:0.09")
	pay := &Pay{Address: testXMR, Net: moneroStagenet, Prices: Prices{Now: prices}, Wallets: ws, AdminPub: pub}
	f.payer = pay

	codes := NewCodes()
	f.boxes = &Boxes{Dir: t.TempDir(), DB: db}
	keys, err := LoadHostKeys(db.dir)
	if err != nil {
		t.Fatal(err)
	}
	d := &SSHD{DB: db, Pay: pay, Codes: codes, Domain: "mailcover.test", Host: "ssh.mailcover.test", Version: "test", Keys: keys, NewPerMin: 1000, Boxes: f.boxes}
	sl, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { sl.Close() })
	go d.Serve(sl)
	f.sshAddr = sl.Addr().String()

	writeSelfSigned(filepath.Join(db.dir, "tls.crt"), filepath.Join(db.dir, "tls.key"), "mx.mailcover.test")
	cert, _ := tls.LoadX509KeyPair(filepath.Join(db.dir, "tls.crt"), filepath.Join(db.dir, "tls.key"))
	relay := NewRelay("mx.mailcover.test", "mailcover.test", nil)
	relay.STS, relay.RootCAs, relay.Timeout = nil, pool, 10*time.Second
	relay.LookupMX = func(context.Context, string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx.target.test.", Pref: 10}}, nil
	}
	relay.Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, f.mx.addr)
	}
	srv := &Server{
		Hostname: "mx.mailcover.test", Domain: "mailcover.test", MaxSize: 1 << 20,
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Relay: relay, DB: db, Codes: codes,
		TXT: func(ctx context.Context, name string) ([]string, error) {
			if f.dnsDown.Load() {
				return nil, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
			}
			return testDNS().lookup(ctx, name)
		}, Boxes: f.boxes,
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { l.Close() })
	go srv.Serve(l)
	f.smtpAddr = l.Addr().String()
	return f
}

type device struct {
	signer ssh.Signer
	priv   ed25519.PrivateKey
}

func newDevice() device {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return device{s, k}
}

// raw führt einen Befehl aus und liefert stdout und stderr getrennt, als Bytes.
func (f *flow) raw(dev device, cmd string) ([]byte, string) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "egal", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		f.t.Fatalf("ssh: %v", err)
	}
	defer c.Close()
	s, _ := c.NewSession()
	var out bytes.Buffer
	var errOut strings.Builder
	s.Stdout, s.Stderr = &out, &errOut
	if err := s.Run(cmd); err != nil {
		f.t.Fatalf("%s: %v %s", cmd, err, errOut.String())
	}
	return out.Bytes(), errOut.String()
}

// newAlias legt einen Alias an: stdout ist genau die Adresse, der Hinweis zum Ablegen steht auf stderr.
func (f *flow) newAlias(dev device, cmd string) string {
	f.t.Helper()
	out, errOut := f.raw(dev, cmd)
	alias := string(out)
	if !strings.HasSuffix(alias, "@mailcover.test\n") || strings.Count(alias, "\n") != 1 {
		f.t.Fatalf("%s: stdout %q", cmd, alias)
	}
	if errOut != aliasNote {
		f.t.Fatalf("%s: stderr %q", cmd, errOut)
	}
	return strings.TrimSpace(alias)
}

// ssh führt einen Befehl aus und liefert Ausgabe und Exit-Status.
func (f *flow) ssh(dev device, cmd string) (string, int) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "egal", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		f.t.Fatalf("ssh: %v", err)
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		f.t.Fatal(err)
	}
	var out, errOut strings.Builder
	s.Stdout, s.Stderr = &out, &errOut
	err = s.Run(cmd)
	code := 0
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitStatus()
	} else if err != nil {
		f.t.Fatalf("%s: %v", cmd, err)
	}
	return out.String() + errOut.String(), code
}

func (f *flow) must(dev device, cmd string) string {
	f.t.Helper()
	out, code := f.ssh(dev, cmd)
	if code != 0 {
		f.t.Fatalf("%s: exit %d: %s", cmd, code, out)
	}
	return out
}

func (f *flow) fails(dev device, cmd, want string) {
	f.t.Helper()
	out, code := f.ssh(dev, cmd)
	if code != 1 || !strings.Contains(out, want) {
		f.t.Fatalf("%s: exit %d, %q, erwartet %q", cmd, code, out, want)
	}
}

// pay lässt beide Wallets dieselbe Zahlung melden.
func (f *flow) pay(voucher string, amount, height uint64) {
	pid := paymentID(voucher)
	j := "[" + bulkJSON(hex.EncodeToString(pid[:]), fmt.Sprintf("%064x", height+amount), amount, height, 0, 0) + "]"
	for _, w := range f.wallets {
		w.mu.Lock()
		w.payments = j
		w.mu.Unlock()
	}
	// Im Betrieb liegen zwischen Zahlung und Einlösung Minuten, hier nicht: geteilte Abfrage verwerfen
	f.payer.mu.Lock()
	f.payer.view = nil
	f.payer.mu.Unlock()
}

// mail schickt eine Mail per SMTP und liefert den Code der Antwort auf DATA.
func (f *flow) mail(from, rcpt, msg string) int {
	f.t.Helper()
	c := dialTLS(f.t, f.smtpAddr)
	defer c.Close()
	if err := c.Mail(from); err != nil {
		return code(err)
	}
	if err := c.Rcpt(rcpt); err != nil {
		return code(err)
	}
	w, err := c.Data()
	if err != nil {
		return code(err)
	}
	w.Write([]byte(strings.ReplaceAll(msg, "\n", "\r\n")))
	if err := w.Close(); err != nil {
		return code(err)
	}
	return 250
}

func signedMail(t *testing.T, from, to, subject string) string {
	msg := "From: <" + from + ">\nTo: <" + to + ">\nSubject: " + subject + "\nDate: " +
		time.Now().Format(time.RFC1123Z) + "\nMessage-ID: <x@example.com>\n\nhallo\n"
	return signMail(t, msg, tsig{key: testRSAKey(), s: "rsa", t: time.Now().Unix()})
}

var reVerify = regexp.MustCompile(`to:\s+(v-[a-z2-7]+@mailcover\.test)\s+subject:\s+(mailcover [a-z2-7]+)`)

func TestFlowNewUser(t *testing.T) {
	f := newFlow(t)
	me := newDevice()

	if out := f.must(me, "help"); !strings.Contains(out, "buy 20|100") {
		t.Fatal(out)
	}
	f.fails(me, "status", "no account")
	f.fails(me, "new a@example.com", "no account")

	// Kaufen und zahlen
	out := f.must(me, "buy 20")
	voucher := regexp.MustCompile(`g20-[a-z2-7]{26}`).FindString(out)
	if voucher == "" || !strings.Contains(out, "0.015 XMR") || !strings.Contains(out, "monero:5") {
		t.Fatal(out)
	}
	f.fails(me, "redeem "+voucher, "not paid")
	f.pay(voucher, 15_000_000_000, 998) // nur 2 Bestätigungen
	f.fails(me, "redeem "+voucher, "not paid")
	f.pay(voucher, 10_000_000_000, 980)
	f.fails(me, "redeem "+voucher, "pay the rest")
	f.pay(voucher, 15_000_000_000, 980)
	if out := f.must(me, "redeem "+voucher); !strings.Contains(out, "credits: 20") {
		t.Fatal(out)
	}
	f.fails(newDevice(), "redeem "+voucher, "already")

	// Adresse bestätigen
	f.fails(me, "new alice@example.com", "not confirmed")
	m := reVerify.FindStringSubmatch(f.must(me, "verify"))
	if m == nil {
		t.Fatal("verify-Ausgabe")
	}
	if c := f.mail("alice@example.com", m[1], signedMail(t, "alice@example.com", m[1], "mailcover falsch")); c != 550 {
		t.Fatalf("falscher Betreff: %d", c)
	}
	// Das Token ist nach einem Versuch verbraucht
	if c := f.mail("alice@example.com", m[1], signedMail(t, "alice@example.com", m[1], m[2])); c != 550 {
		t.Fatalf("Token zweimal: %d", c)
	}
	m = reVerify.FindStringSubmatch(f.must(me, "verify"))
	if c := f.mail("", m[1], signedMail(t, "alice@example.com", m[1], m[2])); c != 550 {
		t.Fatalf("leerer Absender: %d", c)
	}
	m = reVerify.FindStringSubmatch(f.must(me, "verify"))
	// DNS gerade weg: vorläufig ablehnen, das Token bleibt für den nächsten Versuch des Absenders
	f.dnsDown.Store(true)
	if c := f.mail("alice@example.com", m[1], signedMail(t, "alice@example.com", m[1], m[2])); c != 451 {
		t.Fatalf("DNS weg: %d", c)
	}
	f.dnsDown.Store(false)
	if c := f.mail("alice@example.com", m[1], signedMail(t, "alice@example.com", m[1], strings.ToUpper(m[2]))); c != 250 {
		t.Fatalf("Bestätigung: %d", c)
	}
	if out := f.must(me, "status"); !strings.Contains(out, "addresses: 1 of 3") {
		t.Fatal(out)
	}

	// Alias anlegen, Mail geht durch, löschen
	alias := f.newAlias(me, "new Alice@Example.com")
	if !strings.HasSuffix(alias, "@mailcover.test") {
		t.Fatal(alias)
	}
	if c := f.mail("shop@shop.example", alias, "Subject: hi\n\nhallo\n"); c != 250 {
		t.Fatalf("weiterleiten: %d", c)
	}
	f.mx.mu.Lock()
	to, body := f.mx.to, f.mx.body
	f.mx.mu.Unlock()
	if to != "<alice@example.com>" || !strings.Contains(body, "X-Mailcover-Alias: "+alias) {
		t.Fatalf("zugestellt an %q: %q", to, body)
	}
	if out := f.must(me, "status"); !strings.Contains(out, "credits:   19") {
		t.Fatal(out)
	}
	stranger := newDevice()
	f.fails(stranger, "off "+alias, "no account")
	f.must(me, "off "+alias)
	if c := f.mail("shop@shop.example", alias, "Subject: hi\n\nhallo\n"); c != 550 {
		t.Fatalf("nach off: %d", c)
	}

	// Zweites Gerät
	code := regexp.MustCompile(`link ([a-z2-7]{13})`).FindStringSubmatch(f.must(me, "link"))
	phone := newDevice()
	f.must(phone, "link "+code[1])
	f.fails(newDevice(), "link "+code[1], "unknown or expired")
	a2 := f.newAlias(phone, "new alice@example.com")
	f.must(me, "off "+a2)
	keys := f.must(phone, "keys")
	if strings.Count(keys, "\n") != 2 || !strings.Contains(keys, "(this device)") {
		t.Fatal(keys)
	}
	n := "1"
	if strings.HasPrefix(keys, "1 ") && strings.Contains(strings.SplitN(keys, "\n", 2)[0], "(this device)") {
		n = "2"
	}
	f.must(phone, "revoke "+n)
	if _, c := f.ssh(me, "status"); c == 0 && n == "1" {
		t.Fatal("gesperrtes Gerät")
	}
}

func TestFlowAdminVoucherAndStop(t *testing.T) {
	f := newFlow(t)
	me := newDevice()
	v := SignAdminVoucher(f.adminKey, 3, time.Now().AddDate(0, 0, 1))
	if out := f.must(me, "redeem "+v); !strings.Contains(out, "credits: 3") {
		t.Fatal(out)
	}
	f.fails(newDevice(), "redeem "+v, "already")
	old := SignAdminVoucher(f.adminKey, 3, time.Now().AddDate(0, 0, -2))
	f.fails(newDevice(), "redeem "+old, "expired")
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	f.fails(newDevice(), "redeem "+SignAdminVoucher(other, 100, time.Now().AddDate(0, 0, 1)), "not a valid voucher")

	// Ein Alias an ein Opfer, das ihn per stop-Adresse löscht
	alias, _ := f.db.AdminAlias(f.key, "victim@example.com", "")
	stop := "stop-" + alias + "@mailcover.test"
	if c := f.mail("mallory@other.org", stop, signedMail(t, "mallory@other.org", stop, "mailcover stop "+alias)); c != 550 {
		t.Fatalf("fremder stop: %d", c)
	}
	if _, ok := f.db.Lookup(alias); !ok {
		t.Fatal("fremder stop hat gelöscht")
	}
	if c := f.mail("victim@example.com", stop, signedMail(t, "victim@example.com", stop, "mailcover stop "+alias)); c != 250 {
		t.Fatalf("stop: %d", c)
	}
	if _, ok := f.db.Lookup(alias); ok {
		t.Fatal("stop hat nicht gelöscht")
	}
}

func TestFlowUnknownKeysLookAlike(t *testing.T) {
	f := newFlow(t)
	a, _ := f.ssh(newDevice(), "status")
	b, _ := f.ssh(newDevice(), "status")
	if a != b {
		t.Fatalf("Antworten für fremde Schlüssel unterscheiden sich: %q %q", a, b)
	}
	if out, c := f.ssh(newDevice(), "rm -rf /"); c != 1 || !strings.Contains(out, "no account") {
		t.Fatal(out)
	}
}

func TestSSHRejectsWeakAndOldAlgorithms(t *testing.T) {
	f := newFlow(t)
	try := func(cfg *ssh.ClientConfig) error {
		cfg.User, cfg.HostKeyCallback, cfg.Timeout = "x", ssh.InsecureIgnoreHostKey(), 5*time.Second
		if cfg.Auth == nil {
			cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(newDevice().signer)}
		}
		c, err := ssh.Dial("tcp", f.sshAddr, cfg)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := try(&ssh.ClientConfig{Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeDH14SHA256}}}); err == nil {
		t.Fatal("DH14 angenommen")
	}
	if err := try(&ssh.ClientConfig{Config: ssh.Config{Ciphers: []string{ssh.CipherAES128CTR}}}); err == nil {
		t.Fatal("AES-CTR angenommen")
	}
	if err := try(&ssh.ClientConfig{Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}}}); err != nil {
		t.Fatalf("ML-KEM abgelehnt: %v", err)
	}
	if err := try(&ssh.ClientConfig{Auth: []ssh.AuthMethod{ssh.Password("x")}}); err == nil {
		t.Fatal("Passwort angenommen")
	}
}

// Geräte kommen und gehen: kein Satz bleibt zurück, ein gesperrter Schlüssel kann gleich neu anfangen,
// Codes und Sperren sind je Konto und Tag begrenzt.
func TestFlowDevicesChurn(t *testing.T) {
	f := newFlow(t)
	me := newDevice()
	a, err := f.db.Redeem(me.signer.PublicKey().Marshal(), "g20-churn", 20, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reCode := regexp.MustCompile(`link ([a-z2-7]{13})`)
	before := usedAccts(f.db)
	for range 2 {
		phone := newDevice()
		f.must(phone, "link "+reCode.FindStringSubmatch(f.must(me, "link"))[1])
		f.must(me, "revoke 2")
	}
	if n := usedAccts(f.db); n != before {
		t.Fatalf("belegte Konto-Plätze %d, vorher %d", n, before)
	}

	// Altes Gerät (Etikett nur Zufall): nach revoke direkt redeem, ohne vorher einen anderen Befehl
	old := newDevice()
	putOldDevice(t, f.db, a.ID, old.signer.PublicKey().Marshal())
	f.must(me, "revoke 2")
	v := regexp.MustCompile(`g20-[a-z2-7]{26}`).FindString(f.must(old, "buy 20"))
	f.pay(v, 15_000_000_000, 980)
	if out := f.must(old, "redeem "+v); !strings.Contains(out, "credits: 20") {
		t.Fatal(out)
	}

	for range 8 {
		f.must(me, "link")
	}
	f.fails(me, "link", "too many link codes today")
	for range 7 {
		f.fails(me, "revoke 5", "no device")
	}
	f.fails(me, "revoke 5", "too many revokes today")
}
