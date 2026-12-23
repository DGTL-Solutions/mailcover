package sshd

// The whole path of a new user: SSH key, buy a voucher, pay (two fake wallets),
// redeem, confirm an address via DKIM-signed mail, create an alias, forward mail, delete,
// second device, admin voucher, stop address.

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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/DGTL-Solutions/mailcover/internal/appstore"
	"github.com/DGTL-Solutions/mailcover/internal/devicecheck"
	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/pay"
	"github.com/DGTL-Solutions/mailcover/internal/pull"
	"github.com/DGTL-Solutions/mailcover/internal/relay"
	"github.com/DGTL-Solutions/mailcover/internal/smtpd"
	"github.com/DGTL-Solutions/mailcover/internal/store"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
	"github.com/DGTL-Solutions/mailcover/internal/tlsutil"
)

const testXMR = "52jzuBBUMty3xPL3JsQxGP74LDuV6E1LS8Zda1PbdqQjGzFmH6N9ep9McbFKMALujVT9S5mKpbEgC5VPhfoAiVj8LdAqbp6"

type flow struct {
	apple    *testutil.ApplePKI
	t        *testing.T
	db       *store.DB
	key      []byte
	sshAddr  string
	smtpAddr string
	mx       *testutil.FakeMX
	wallets  [2]*testutil.FakeWallet
	payer    *pay.Pay
	adminKey ed25519.PrivateKey
	boxes    *pull.Boxes
	dnsDown  atomic.Bool // TXT lookups run into a timeout
}

func newFlow(t *testing.T) *flow {
	t.Helper()
	db, key := testutil.NewTestDB(t)
	f := &flow{t: t, db: db, key: key, mx: &testutil.FakeMX{}}
	pool, leaf := testutil.PKI(t, "mx.target.test")
	f.mx.Cert = leaf
	f.mx.Start(t)

	var ws [2]*pay.Wallet
	for i := range ws {
		f.wallets[i], ws[i] = newFakeWallet(t)
		f.wallets[i].Height = 1000
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.adminKey = priv
	prices, _ := pay.ParsePrices("20:0.015,100:0.045,pull:0.09")
	euro := &pay.EuroPrices{DB: db}
	euro.Rate.Store(&pay.Rate{Cents: 40000, At: time.Now()})
	pay := &pay.Pay{Euro: euro, Address: testXMR, Net: pay.Stagenet, Prices: pay.Prices{Now: prices}, Wallets: ws, AdminPub: pub}
	f.payer = pay

	codes := limits.NewCodes()
	f.boxes = &pull.Boxes{Dir: t.TempDir(), DB: db}
	keys, err := LoadHostKeys(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	f.apple = testutil.NewApplePKI(t, true, true)
	apple := appstore.New("de.mailcover.app", map[string]uint32{
		"de.mailcover.app.credits20":  20,
		"de.mailcover.app.aliases100": 100,
		"de.mailcover.app.aliases500": 500,
	}, false).WithRoots(f.apple.Roots)
	apple.Pull = map[string]bool{"de.mailcover.app.pull1y": true}
	d := &SSHD{Push: true, DB: db, Pay: pay, Codes: codes, Domain: "mailcover.test", Host: "ssh.mailcover.test", Version: "test", Keys: keys, NewPerMin: 1000, Boxes: f.boxes, Apple: apple, API: "https://api.mailcover.test", Free: &fakeDevices{}}
	sl, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { sl.Close() })
	go d.Serve(sl)
	f.sshAddr = sl.Addr().String()

	tlsutil.WriteSelfSigned(filepath.Join(db.Dir, "tls.crt"), filepath.Join(db.Dir, "tls.key"), "mx.mailcover.test")
	cert, _ := tls.LoadX509KeyPair(filepath.Join(db.Dir, "tls.crt"), filepath.Join(db.Dir, "tls.key"))
	relay := relay.NewRelay("mx.mailcover.test", "mailcover.test", nil)
	relay.STS, relay.RootCAs, relay.Timeout = nil, pool, 10*time.Second
	relay.LookupMX = func(context.Context, string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx.target.test.", Pref: 10}}, nil
	}
	relay.Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, f.mx.Addr)
	}
	srv := &smtpd.Server{
		Hostname: "mx.mailcover.test", Domain: "mailcover.test", MaxSize: 1 << 20,
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Relay: relay, DB: db, Codes: codes,
		TXT: func(ctx context.Context, name string) ([]string, error) {
			if f.dnsDown.Load() {
				return nil, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
			}
			return testutil.DKIMLookup(ctx, name)
		}, Boxes: f.boxes,
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { l.Close() })
	go srv.Serve(l)
	f.smtpAddr = l.Addr().String()
	return f
}

// raw runs a command and returns stdout and stderr separately, as bytes.
func (f *flow) raw(dev testutil.Device, cmd string) ([]byte, string) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "any", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.Signer)},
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

// newAlias creates an alias: stdout is exactly the address, the note about saving it goes to stderr.
func (f *flow) newAlias(dev testutil.Device, cmd string) string {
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

// ssh runs a command and returns output and exit status.
func (f *flow) ssh(dev testutil.Device, cmd string) (string, int) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "any", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.Signer)},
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

func (f *flow) must(dev testutil.Device, cmd string) string {
	f.t.Helper()
	out, code := f.ssh(dev, cmd)
	if code != 0 {
		f.t.Fatalf("%s: exit %d: %s", cmd, code, out)
	}
	return out
}

func (f *flow) fails(dev testutil.Device, cmd, want string) {
	f.t.Helper()
	out, code := f.ssh(dev, cmd)
	if code != 1 || !strings.Contains(out, want) {
		f.t.Fatalf("%s: exit %d, %q, want %q", cmd, code, out, want)
	}
}

// pay makes both wallets report the same payment.
func (f *flow) pay(voucher string, amount, height uint64) {
	pid := store.PaymentID(voucher)
	j := "[" + testutil.BulkJSON(hex.EncodeToString(pid[:]), fmt.Sprintf("%064x", height+amount), amount, height, 0, 0) + "]"
	for _, w := range f.wallets {
		w.Mu.Lock()
		w.Payments = j
		w.Mu.Unlock()
	}
	// In production minutes pass between payment and redemption, not here: drop the shared query
	f.payer.DropView()
}

// mail sends a mail via SMTP and returns the reply code to DATA.
func (f *flow) mail(from, rcpt, msg string) int {
	f.t.Helper()
	c := testutil.DialTLS(f.t, f.smtpAddr)
	defer c.Close()
	if err := c.Mail(from); err != nil {
		return testutil.SMTPCode(err)
	}
	if err := c.Rcpt(rcpt); err != nil {
		return testutil.SMTPCode(err)
	}
	w, err := c.Data()
	if err != nil {
		return testutil.SMTPCode(err)
	}
	w.Write([]byte(strings.ReplaceAll(msg, "\n", "\r\n")))
	if err := w.Close(); err != nil {
		return testutil.SMTPCode(err)
	}
	return 250
}

var reVerify = regexp.MustCompile(`to:\s+(v-[a-z2-7]+@mailcover\.test)\s+subject:\s+(mailcover [a-z2-7]+)`)

func TestFlowNewUser(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()

	if out := f.must(me, "help"); !strings.Contains(out, "buy 100|500") {
		t.Fatal(out)
	}
	f.fails(me, "status", "no account")
	f.fails(me, "new a@example.com", "no account")

	// Buy and pay
	out := f.must(me, "buy 100")
	voucher := regexp.MustCompile(`m-[a-z2-7]{84}`).FindString(out)
	if voucher == "" || !strings.Contains(out, "0.016225 XMR") || !strings.Contains(out, "monero:5") {
		t.Fatal(out)
	}
	f.fails(me, "redeem "+voucher, "not paid")
	f.pay(voucher, 16_225_000_000, 998) // only 2 confirmations
	f.fails(me, "redeem "+voucher, "not paid")
	f.pay(voucher, 10_000_000_000, 980)
	f.fails(me, "redeem "+voucher, "pay the rest")
	f.pay(voucher, 16_225_000_000, 980)
	if out := f.must(me, "redeem "+voucher); !strings.Contains(out, "credits: 100") {
		t.Fatal(out)
	}
	f.fails(testutil.NewDevice(), "redeem "+voucher, "already")

	// Confirm address
	f.fails(me, "new alice@example.com", "not confirmed")
	m := reVerify.FindStringSubmatch(f.must(me, "verify"))
	if m == nil {
		t.Fatal("verify output")
	}
	if c := f.mail("alice@example.com", m[1], testutil.SignedMail(t, "alice@example.com", m[1], "mailcover wrong")); c != 550 {
		t.Fatalf("wrong subject: %d", c)
	}
	// The token is used up after one attempt
	if c := f.mail("alice@example.com", m[1], testutil.SignedMail(t, "alice@example.com", m[1], m[2])); c != 550 {
		t.Fatalf("token twice: %d", c)
	}
	m = reVerify.FindStringSubmatch(f.must(me, "verify"))
	if c := f.mail("", m[1], testutil.SignedMail(t, "alice@example.com", m[1], m[2])); c != 550 {
		t.Fatalf("empty sender: %d", c)
	}
	m = reVerify.FindStringSubmatch(f.must(me, "verify"))
	// DNS down right now: reject temporarily, the token stays for the sender's next attempt
	f.dnsDown.Store(true)
	if c := f.mail("alice@example.com", m[1], testutil.SignedMail(t, "alice@example.com", m[1], m[2])); c != 451 {
		t.Fatalf("DNS down: %d", c)
	}
	f.dnsDown.Store(false)
	if c := f.mail("alice@example.com", m[1], testutil.SignedMail(t, "alice@example.com", m[1], strings.ToUpper(m[2]))); c != 250 {
		t.Fatalf("confirmation: %d", c)
	}
	if out := f.must(me, "status"); !strings.Contains(out, "addresses: 1 of 3") {
		t.Fatal(out)
	}

	// Create alias, mail goes through, delete
	alias := f.newAlias(me, "new Alice@Example.com")
	if !strings.HasSuffix(alias, "@mailcover.test") {
		t.Fatal(alias)
	}
	if c := f.mail("shop@shop.example", alias, "Subject: hi\n\nhello\n"); c != 250 {
		t.Fatalf("forward: %d", c)
	}
	f.mx.Mu.Lock()
	to, body := f.mx.To, f.mx.Body
	f.mx.Mu.Unlock()
	if to != "<alice@example.com>" || !strings.Contains(body, "X-Mailcover-Alias: "+alias) {
		t.Fatalf("delivered to %q: %q", to, body)
	}
	if out := f.must(me, "status"); !strings.Contains(out, "credits:   99") {
		t.Fatal(out)
	}
	stranger := testutil.NewDevice()
	f.fails(stranger, "off "+alias, "no account")
	f.must(me, "off "+alias)
	if c := f.mail("shop@shop.example", alias, "Subject: hi\n\nhello\n"); c != 550 {
		t.Fatalf("after off: %d", c)
	}

	// Second device
	code := regexp.MustCompile(`link ([a-z2-7]{13})`).FindStringSubmatch(f.must(me, "link"))
	phone := testutil.NewDevice()
	f.must(phone, "link "+code[1])
	f.fails(testutil.NewDevice(), "link "+code[1], "unknown or expired")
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
		t.Fatal("revoked device")
	}
}

func TestFlowAdminVoucherAndStop(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()
	v := pay.SignAdminVoucher(f.adminKey, 3, time.Now().AddDate(0, 0, 1))
	if out := f.must(me, "redeem "+v); !strings.Contains(out, "credits: 3") {
		t.Fatal(out)
	}
	f.fails(testutil.NewDevice(), "redeem "+v, "already")
	old := pay.SignAdminVoucher(f.adminKey, 3, time.Now().AddDate(0, 0, -2))
	f.fails(testutil.NewDevice(), "redeem "+old, "expired")
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	f.fails(testutil.NewDevice(), "redeem "+pay.SignAdminVoucher(other, 100, time.Now().AddDate(0, 0, 1)), "not a valid voucher")

	// An alias to a victim, who deletes it via the stop address
	alias, _ := f.db.AdminAlias(f.key, "victim@example.com", "")
	stop := "stop-" + alias + "@mailcover.test"
	if c := f.mail("mallory@other.org", stop, testutil.SignedMail(t, "mallory@other.org", stop, "mailcover stop "+alias)); c != 550 {
		t.Fatalf("foreign stop: %d", c)
	}
	if _, ok := f.db.Lookup(alias); !ok {
		t.Fatal("foreign stop deleted")
	}
	if c := f.mail("victim@example.com", stop, testutil.SignedMail(t, "victim@example.com", stop, "mailcover stop "+alias)); c != 250 {
		t.Fatalf("stop: %d", c)
	}
	if _, ok := f.db.Lookup(alias); ok {
		t.Fatal("stop did not delete")
	}
}

func TestFlowUnknownKeysLookAlike(t *testing.T) {
	f := newFlow(t)
	a, _ := f.ssh(testutil.NewDevice(), "status")
	b, _ := f.ssh(testutil.NewDevice(), "status")
	if a != b {
		t.Fatalf("replies for unknown keys differ: %q %q", a, b)
	}
	if out, c := f.ssh(testutil.NewDevice(), "rm -rf /"); c != 1 || !strings.Contains(out, "no account") {
		t.Fatal(out)
	}
}

func TestSSHRejectsWeakAndOldAlgorithms(t *testing.T) {
	f := newFlow(t)
	try := func(cfg *ssh.ClientConfig) error {
		cfg.User, cfg.HostKeyCallback, cfg.Timeout = "x", ssh.InsecureIgnoreHostKey(), 5*time.Second
		if cfg.Auth == nil {
			cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(testutil.NewDevice().Signer)}
		}
		c, err := ssh.Dial("tcp", f.sshAddr, cfg)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := try(&ssh.ClientConfig{Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeDH14SHA256}}}); err == nil {
		t.Fatal("DH14 accepted")
	}
	if err := try(&ssh.ClientConfig{Config: ssh.Config{Ciphers: []string{ssh.CipherAES128CTR}}}); err == nil {
		t.Fatal("AES-CTR accepted")
	}
	if err := try(&ssh.ClientConfig{Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}}}); err != nil {
		t.Fatalf("ML-KEM rejected: %v", err)
	}
	if err := try(&ssh.ClientConfig{Auth: []ssh.AuthMethod{ssh.Password("x")}}); err == nil {
		t.Fatal("password accepted")
	}
}

// Devices come and go: no record is left behind, a revoked key can start over right away,
// codes and revokes are limited per account and day.
func TestFlowDevicesChurn(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()
	a, err := f.db.Redeem(me.Signer.PublicKey().Marshal(), "g20-churn", 20, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reCode := regexp.MustCompile(`link ([a-z2-7]{13})`)
	before := testutil.UsedAccts(f.db)
	for range 2 {
		phone := testutil.NewDevice()
		f.must(phone, "link "+reCode.FindStringSubmatch(f.must(me, "link"))[1])
		f.must(me, "revoke 2")
	}
	if n := testutil.UsedAccts(f.db); n != before {
		t.Fatalf("used account slots %d, before %d", n, before)
	}

	// Old device (label only random): redeem right after revoke, without another command first
	old := testutil.NewDevice()
	if err := f.db.PutOldDevice(a.ID, old.Signer.PublicKey().Marshal()); err != nil {
		t.Fatal(err)
	}
	f.must(me, "revoke 2")
	v := regexp.MustCompile(`m-[a-z2-7]{84}`).FindString(f.must(old, "buy 100"))
	f.pay(v, 16_225_000_000, 980)
	if out := f.must(old, "redeem "+v); !strings.Contains(out, "credits: 100") {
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

// testutil.NewFakeWallet starts a fake monero-wallet-rpc and returns it with a Wallet that talks to it.
func newFakeWallet(t *testing.T) (*testutil.FakeWallet, *pay.Wallet) {
	f, url := testutil.NewFakeWallet(t)
	return f, &pay.Wallet{URL: url, User: testutil.WalletUser, Pass: testutil.WalletPass}
}

// An App Store purchase from the iOS app creates the account, counts once, and a forged or foreign one counts never.
func TestRedeemApple(t *testing.T) {
	f := newFlow(t)
	me, other := testutil.NewDevice(), testutil.NewDevice()
	now := time.Now()
	tx := func(id, product string) map[string]any {
		return map[string]any{"transactionId": id, "bundleId": "de.mailcover.app", "productId": product,
			"purchaseDate": now.Add(-time.Minute).UnixMilli(), "type": "Consumable", "environment": "Production"}
	}
	jws := f.apple.Sign(t, tx("1000000001", "de.mailcover.app.credits20"))
	if len(jws) < 300 {
		t.Fatal("short JWS")
	}
	if out := f.must(me, "redeem-apple "+jws); !strings.Contains(out, "credits: 20") {
		t.Fatalf("redeem: %q", out)
	}
	if out := f.must(me, "status"); !strings.Contains(out, "credits:   20") {
		t.Fatalf("status: %q", out)
	}
	// The same purchase again, from this or another key
	f.fails(me, "redeem-apple "+jws, "already redeemed")
	f.fails(other, "redeem-apple "+jws, "already redeemed")
	f.fails(other, "status", "no account")
	// Both new packages top up the same account and still count only once.
	for _, tc := range []struct{ id, sku, want string }{
		{"1000000004", "aliases100", "credits: 120"},
		{"1000000005", "aliases500", "credits: 620"},
	} {
		receipt := f.apple.Sign(t, tx(tc.id, "de.mailcover.app."+tc.sku))
		if got := strings.TrimSpace(f.must(me, "redeem-apple "+receipt)); got != tc.want {
			t.Fatalf("%s: got %q", tc.sku, got)
		}
		f.fails(other, "redeem-apple "+receipt, "already redeemed")
	}
	// Signed by someone else
	foreign := testutil.NewApplePKI(t, true, true).Sign(t, tx("1000000002", "de.mailcover.app.credits20"))
	f.fails(other, "redeem-apple "+foreign, "not a valid App Store purchase")
	f.fails(other, "redeem-apple "+f.apple.Sign(t, tx("1000000003", "de.mailcover.app.pull")), "unknown product")
}

// token: stdout is exactly the token, the note goes to stderr; the token is a device in keys and goes with revoke.
func TestFlowToken(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()
	a, err := f.db.Redeem(me.Signer.PublicKey().Marshal(), "g20-token", 20, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.fails(me, "token me@example.org", "not confirmed")
	f.fails(me, "token x@mailcover.test", "not a valid address")
	f.fails(me, "token nonsense", "not a valid address")
	f.fails(testutil.NewDevice(), "token me@example.org", "no account")
	if err := f.db.AddAddress(a.ID, "me@example.org"); err != nil {
		t.Fatal(err)
	}
	out, errOut := f.raw(me, "token ME@example.org")
	tok := strings.TrimSuffix(string(out), "\n")
	if !strings.HasPrefix(tok, "mct1_") || strings.Contains(tok, "\n") || !strings.Contains(errOut, "https://api.mailcover.test") || !strings.Contains(errOut, "shown once") {
		t.Fatalf("stdout %q, stderr %q", out, errOut)
	}
	acct, addr, err := f.db.TokenAccount(tok)
	if err != nil || acct != a.ID || addr != "me@example.org" {
		t.Fatalf("token opens to %q: %v", addr, err)
	}
	keys := f.must(me, "keys")
	if !strings.Contains(keys, "1  ") || !strings.Contains(keys, "(this device)") || !strings.Contains(keys, "2  ") || !strings.Contains(keys, "(API token)") {
		t.Fatalf("keys: %q", keys)
	}
	f.fails(me, "revoke 1", "last device")
	if out := f.must(me, "revoke 2"); !strings.Contains(out, "revoked") {
		t.Fatal(out)
	}
	if _, _, err := f.db.TokenAccount(tok); err == nil {
		t.Fatal("revoked token still works")
	}
	// Attempts count, failed ones too (each costs an Argon2id): one failed, one made, three more
	for range 3 {
		f.must(me, "token me@example.org")
	}
	f.fails(me, "token me@example.org", "5 new tokens per day")
	if h := f.must(me, "help"); !strings.Contains(h, "token <address>") {
		t.Fatal("help without token")
	}
}

func TestFailedNewDoesNotSpendDailyQuota(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()
	a, err := f.db.Redeem(me.Signer.PublicKey().Marshal(), "g20-day", 20, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.AddAddress(a.ID, "me@example.org"); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		f.fails(me, "new typo@example.org", "not confirmed")
		f.fails(me, "new --pull", store.ErrNoPull.Error())
	}
	f.must(me, "new me@example.org")
	after, _ := f.db.Account(a.ID)
	if after.Credits != 19 {
		t.Fatalf("credits: %d", after.Credits)
	}
}

func TestMoneroPackages(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()
	f.fails(me, "buy 20", "packages: 100 or 500")
	out := f.must(me, "buy 500")
	voucher := regexp.MustCompile(`m-[a-z2-7]{84}`).FindString(out)
	if voucher == "" || !strings.Contains(out, "0.032475 XMR") || !strings.Contains(out, "720 blocks") {
		t.Fatal(out)
	}
	f.pay(voucher, 32_475_000_000, 980)
	if got := f.must(me, "redeem "+voucher); !strings.Contains(got, "credits: 500") {
		t.Fatal(got)
	}
	f.fails(me, "redeem "+voucher, "already")
}

// fakeDevices stands in for Apple: each token is one iPhone.
type fakeDevices struct{ used sync.Map }

func (f *fakeDevices) Claim(token string) error {
	if _, used := f.used.LoadOrStore(token, true); used {
		return devicecheck.ErrUsed
	}
	return nil
}

func TestFlowFreeAliases(t *testing.T) {
	f := newFlow(t)
	me, second := testutil.NewDevice(), testutil.NewDevice()
	if out := f.must(me, "free aXBob25l"); !strings.Contains(out, "credits: 3") {
		t.Fatal(out)
	}
	f.fails(me, "free b3RoZXI=", "only for new accounts")
	f.fails(second, "free aXBob25l", "already had")
	if out := f.must(me, "status"); !strings.Contains(out, "credits:   3") {
		t.Fatal(out)
	}
}

func TestFlowDeleteAccount(t *testing.T) {
	f := newFlow(t)
	me := testutil.NewDevice()
	f.must(me, "free b25l")
	if out := f.must(me, "help"); !strings.Contains(out, " free <token>") {
		t.Fatal(out)
	}
	s, _ := f.db.Whoami(me.Signer.PublicKey().Marshal())
	f.fails(me, "delete-account", "unknown command")
	f.must(me, "delete-account yes")
	f.fails(me, "status", "no account")
	if _, ok := f.db.Account(s.Acct); ok {
		t.Fatal("account still there")
	}
	if _, accts, _, credits := f.db.Stats(); accts != 0 || credits != 0 {
		t.Fatalf("left over: %d records, %d credits", accts, credits)
	}
	f.must(me, "free dHdv") // the key can start over
	jws := f.apple.Sign(t, map[string]any{"transactionId": "4000000001", "bundleId": "de.mailcover.app", "productId": "de.mailcover.app.pull1y",
		"purchaseDate": time.Now().Add(-time.Minute).UnixMilli(), "type": "Non-Renewing Subscription", "environment": "Production"})
	f.must(me, "redeem-apple "+jws)
	s, _ = f.db.Whoami(me.Signer.PublicKey().Marshal())
	f.must(me, "delete-account yes")
	f.boxes.Sweep(time.Now())
	if _, err := os.Stat(filepath.Join(f.boxes.Dir, f.db.BoxDir(store.PullBox(s.Acct)))); !os.IsNotExist(err) {
		t.Fatal("pull mailbox still there")
	}
}
