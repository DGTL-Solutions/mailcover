package main

// SSH-Dienst: Der öffentliche Schlüssel ist das Konto. Jeder Schlüssel wird angenommen, auch ohne
// Konto, damit niemand von außen erfährt, welcher Schlüssel eins hat. Erlaubt ist genau ein Befehl
// pro Verbindung (exec), die Antwort ist Text, der Exit-Status 0 oder 1.

import (
	"archive/tar"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type SSHD struct {
	DB      *DB
	Pay     *Pay // nil = kein Verkauf
	Codes   *Codes
	Domain  string
	Host    string // ssh.mailcover.de, für die Texte
	Version string
	Keys    []ssh.Signer
	Tor     bool   // hinter Tor: alle kommen von 127.0.0.1, Grenzen dann je Schlüssel
	Boxes   *Boxes // Pull-Postfächer, nil = Pull aus
	syncMu  sync.Mutex

	MaxConns, MaxPerIP int
	NewPerMin          int // neue Verbindungen je IP und Minute

	once    sync.Once
	conf    *ssh.ServerConfig
	conns   chan struct{}
	mu      sync.Mutex
	perIP   map[string]int
	perMin  *window
	perHour *window
	perDay  *window
}

func (d *SSHD) init() {
	if d.MaxConns == 0 {
		d.MaxConns = 100
	}
	if d.MaxPerIP == 0 {
		d.MaxPerIP = 5
	}
	if d.NewPerMin == 0 {
		d.NewPerMin = 20
	}
	d.conns = make(chan struct{}, d.MaxConns)
	d.perIP = map[string]int{}
	d.perMin, d.perHour, d.perDay = newWindow(time.Minute), newWindow(time.Hour), newWindow(24*time.Hour)
	c := &ssh.ServerConfig{
		Config: ssh.Config{
			// Ausdrücklich gesetzt, sonst bietet die Bibliothek auch SHA-1-Verfahren an
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519},
			Ciphers:      []string{ssh.CipherAES256GCM, ssh.CipherChaCha20Poly1305},
			MACs:         []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM},
		},
		PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoECDSA256},
		MaxAuthTries:            3,
		ServerVersion:           "SSH-2.0-mailcover",
		// Vor der Signatur: für jeden Schlüssel dieselbe Antwort, nur zu kurze RSA-Schlüssel fallen raus
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !strongKey(key) {
				return nil, errors.New("key too weak")
			}
			return &ssh.Permissions{}, nil
		},
		// Erst nach geprüfter Signatur zählt der Schlüssel. Nur dieser Wert wird später gelesen
		// (CVE-2024-45337: der zuletzt angebotene Schlüssel muss nicht der signierte sein).
		VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			return &ssh.Permissions{Extensions: map[string]string{"pub": string(key.Marshal())}}, nil
		},
	}
	for _, k := range d.Keys {
		c.AddHostKey(k)
	}
	d.conf = c
}

func strongKey(key ssh.PublicKey) bool {
	ck, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	switch k := ck.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048
	case ed25519.PublicKey:
		return true
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256()
	}
	return false
}

func (d *SSHD) Serve(l net.Listener) error {
	d.once.Do(d.init)
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go d.accept(c)
	}
}

// ipKey fasst IPv6 je /64 zusammen.
func ipKey(addr net.Addr) string {
	host, _, _ := net.SplitHostPort(addr.String())
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return ip.String()
}

func (d *SSHD) accept(c net.Conn) {
	defer c.Close()
	select {
	case d.conns <- struct{}{}:
		defer func() { <-d.conns }()
	default:
		return
	}
	ip := ipKey(c.RemoteAddr())
	if !d.Tor {
		if !d.perMin.take(ip, d.NewPerMin) {
			return
		}
		d.mu.Lock()
		if d.perIP[ip] >= d.MaxPerIP {
			d.mu.Unlock()
			return
		}
		d.perIP[ip]++
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			if d.perIP[ip]--; d.perIP[ip] <= 0 {
				delete(d.perIP, ip)
			}
			d.mu.Unlock()
		}()
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(c, d.conf)
	if err != nil {
		return
	}
	defer sc.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	go ssh.DiscardRequests(reqs)
	pub := []byte(sc.Permissions.Extensions["pub"])
	if len(pub) == 0 {
		return
	}
	limitKey := "ip:" + ip
	if d.Tor {
		// Über Tor kommen alle von 127.0.0.1: Grenzen je Schlüssel statt je IP
		limitKey = "key:" + string(pub)
		if !d.perMin.take("tor:"+string(pub), d.NewPerMin) {
			return
		}
	}
	served := false
	for nc := range chans {
		if nc.ChannelType() != "session" || served {
			nc.Reject(ssh.Prohibited, "only one session")
			continue
		}
		served = true
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		extend := func(t time.Duration) { c.SetDeadline(time.Now().Add(t)) }
		go d.session(ch, creqs, pub, limitKey, extend)
	}
}

// session wartet auf genau ein exec oder shell. shell mit Terminal startet den Assistenten,
// ohne Terminal zeigt es die Hilfe. Alles andere: false.
func (d *SSHD) session(ch ssh.Channel, reqs <-chan *ssh.Request, pub []byte, limitKey string, extend func(time.Duration)) {
	defer ch.Close()
	pty := false
	for r := range reqs {
		var cmd string
		switch r.Type {
		case "pty-req":
			pty = true
			r.Reply(true, nil)
			continue
		case "shell":
			if !pty {
				cmd = "help"
				break
			}
			r.Reply(true, nil)
			go func() {
				for r := range reqs { // etwa window-change, wird nicht gebraucht
					if r.WantReply {
						r.Reply(false, nil)
					}
				}
			}()
			extend(wizardIdle + time.Minute)
			d.wizard(ch, extend, pub, limitKey)
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		case "exec":
			var p struct{ Command string }
			if ssh.Unmarshal(r.Payload, &p) != nil || len(p.Command) > 4096 || !printable(p.Command) {
				r.Reply(false, nil)
				continue
			}
			cmd = p.Command
		default:
			r.Reply(false, nil)
			continue
		}
		r.Reply(true, nil)
		var out string
		var code int
		if strings.TrimSpace(cmd) == "pull" {
			out, code = d.pull(ch, pub, extend)
		} else {
			out, code = d.run(pub, limitKey, cmd)
		}
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		if pty {
			out = strings.ReplaceAll(out, "\n", "\r\n") // mit Terminal schreibt der Client CR nicht selbst
		}
		if code == 0 {
			ch.Write([]byte(out))
			// Der Hinweis geht auf stderr: stdout bleibt genau der Alias, Kurzbefehle kopieren ihn so
			if f := strings.Fields(cmd); len(f) > 0 && strings.EqualFold(f[0], "new") {
				ch.Stderr().Write([]byte(aliasNote))
			}
		} else {
			ch.Stderr().Write([]byte(out))
		}
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
		return
	}
}

// aliasNote steht unter jedem neuen Alias. Er stimmt so: Ein Konto kennt seine Aliasse nicht, es gibt
// keine Liste und keinen Befehl, der sie zeigt. Der Alias selbst ist der Schlüssel zu seinem Eintrag.
const aliasNote = `Save this alias somewhere safe now. We keep no list of your aliases,
so we cannot show it to you again or find it for you.
`

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func (d *SSHD) help() string {
	h := "ssh " + d.Host
	return `mailcover: email aliases over SSH. Your SSH key is your account.

  ` + h + ` buy 20|100          voucher and Monero address (20 aliases €5, 100 aliases €15)
  ` + h + ` redeem <voucher>    add the credits to your account, creates it on first use
  ` + h + ` verify              confirm one of your addresses (up to 3)
  ` + h + ` new <address>       new alias that forwards to a confirmed address
  ` + h + ` off <alias>         delete an alias
  ` + h + ` status              credits, addresses, devices
  ` + h + ` forget <address>    remove a confirmed address
  ` + h + ` link [code]         add another device
  ` + h + ` keys | revoke <n>   list or remove devices
  ` + h + ` version             running build

Every alias and voucher is shown once. Save it: we keep no list and cannot look it up.

Pull, for mail that never leaves us in plain text (€30 a year, 20 aliases included):
  ` + h + ` buy pull            voucher for one year of pull
  ` + h + ` new --pull          new alias, mail is encrypted to your key on arrival
  ` + h + ` pull | ack <id>..   fetch encrypted mail (tar of .age files), then delete it
  ` + h + ` pullkey             encrypt new pull mail to this device's key
  mailcover sync ~/Mail     does both and decrypts into a Maildir
  Kept 72 hours at most. Needs an ed25519 key.
`
}

// run führt einen Befehl aus. Fehler gehen als Text mit Exit-Status 1 zurück.
func (d *SSHD) run(pub []byte, limitKey, line string) (string, int) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return d.help(), 0
	}
	cmd, args := strings.ToLower(f[0]), f[1:]
	fail := func(err error) (string, int) { return err.Error(), 1 }

	// Ohne Konto erlaubt
	switch {
	case cmd == "help":
		return d.help(), 0
	case cmd == "version":
		return d.Version, 0
	case cmd == "buy" && len(args) == 1:
		return d.buy(args[0])
	case cmd == "redeem" && len(args) == 1:
		if !d.perHour.take("redeem:"+limitKey, 10) {
			return "too many attempts, try again in an hour", 1
		}
		return d.redeem(pub, args[0])
	case cmd == "link" && len(args) == 1:
		if !d.perHour.take("link:"+limitKey, 10) {
			return "too many attempts, try again in an hour", 1
		}
		acct, issuer, ok := d.Codes.TakeLink(strings.ToLower(args[0]))
		if !ok {
			return "unknown or expired code", 1
		}
		if err := d.DB.LinkKey(acct, issuer, pub); err != nil {
			return "unknown or expired code", 1
		}
		return "linked. This device can now use the account.", 0
	}

	s, err := d.DB.Whoami(pub)
	if err != nil {
		return fail(err)
	}
	if !s.Has {
		return "no account for this key yet. Start with: ssh " + d.Host + " buy 20", 1
	}
	switch {
	case cmd == "status" && len(args) == 0:
		a, ok := d.DB.Account(s.Acct)
		if !ok {
			return fail(errNoAccount)
		}
		addrs, devs := 0, 0
		for _, h := range a.Addr {
			if h != ([16]byte{}) {
				addrs++
			}
		}
		for _, l := range a.Labels {
			if l != ([4]byte{}) {
				devs++
			}
		}
		out := fmt.Sprintf("credits:   %d\naddresses: %d of %d confirmed\ndevices:   %d of %d", a.Credits, addrs, maxAddr, devs, maxDev)
		if a.PullUntil > 0 {
			out += "\npull:      until " + day(a.PullUntil)
			if d.Boxes != nil {
				d.syncBox(a)
				size, n := d.Boxes.Usage(pullBox(a.ID))
				out += fmt.Sprintf(", %d waiting (%d KB)", n, size>>10)
			}
			switch {
			case a.PullKey == ([32]byte{}):
				out += "\n           no pull key: mail waits at the sender. On the device that should read it: ssh " + d.Host + " pullkey"
			case a.PullLabel == s.Label:
				out += "\n           this device holds the pull key"
			}
		}
		return out, 0
	case cmd == "verify" && len(args) == 0:
		token, code, msg := d.startVerify(s.Acct)
		if token == "" {
			return msg, 1
		}
		return fmt.Sprintf(`Send one email from the address you want to confirm:

  to:       v-%s@%s
  subject:  mailcover %s

Within 30 minutes, nothing else in the subject. Then check: ssh %s status`, token, d.Domain, code, d.Host), 0
	case cmd == "new" && len(args) == 1 && args[0] == "--pull":
		if d.Boxes == nil {
			return "pull is not available", 1
		}
		if !d.perDay.take("new:"+string(s.Acct[:]), 20) {
			return "20 new aliases per day, try again tomorrow", 1
		}
		alias, err := d.DB.NewPullForAccount(s.Acct, time.Now())
		if err != nil {
			return fail(err)
		}
		if a, ok := d.DB.Account(s.Acct); ok {
			d.syncBox(a)
		}
		return alias + "@" + d.Domain, 0
	case cmd == "ack" && len(args) > 0 && d.Boxes != nil:
		a, ok := d.DB.Account(s.Acct)
		if !ok || a.PullUntil == 0 {
			return fail(errNoPull)
		}
		return fmt.Sprintf("deleted %d", d.Boxes.Ack(pullBox(a.ID), args)), 0
	case cmd == "pullkey" && len(args) == 0 && d.Boxes != nil:
		a, err := d.DB.SetPullKey(s.Acct, s.Label, pub)
		if err != nil {
			return fail(err)
		}
		if err := d.syncBox(a); err != nil {
			return "try again in a minute", 1
		}
		return "pull mail is now encrypted to this device's key. Mail that already waits stays encrypted to the old one.", 0
	case cmd == "new" && len(args) == 1:
		addr, ok := normAddr(args[0])
		if !ok || strings.HasSuffix(addr, "@"+d.Domain) {
			return "not a valid address", 1
		}
		if !d.perDay.take("new:"+string(s.Acct[:]), 20) {
			return "20 new aliases per day, try again tomorrow", 1
		}
		alias, err := d.DB.NewForAccount(s.Acct, addr)
		if err != nil {
			return fail(err)
		}
		return alias + "@" + d.Domain, 0
	case (cmd == "off" || cmd == "forget") && !d.perHour.take("change:"+string(s.Acct[:]), 60):
		return "too many changes, try again in an hour", 1
	case cmd == "off" && len(args) == 1:
		a, ok := normalizeAlias(args[0])
		if !ok {
			return fail(ErrUnknown)
		}
		if err := d.DB.OffForAccount(s.Acct, a); err != nil {
			return fail(err)
		}
		return "deleted", 0
	case cmd == "forget" && len(args) == 1:
		addr, ok := normAddr(args[0])
		if !ok {
			return "not a valid address", 1
		}
		if err := d.DB.Forget(s.Acct, addr); err != nil {
			return fail(err)
		}
		return "forgotten. Aliases to this address keep forwarding until deleted by the recipient (stop address).", 0
	case cmd == "link" && len(args) == 0:
		if !d.perDay.take("link-new:"+string(s.Acct[:]), 10) {
			return "too many link codes today, try again tomorrow", 1
		}
		return fmt.Sprintf("On the new device, within 10 minutes:\n  ssh %s link %s", d.Host, d.Codes.NewLink(s.Acct, s.Label)), 0
	case cmd == "keys" && len(args) == 0:
		a, ok := d.DB.Account(s.Acct)
		if !ok {
			return fail(errNoAccount)
		}
		var b strings.Builder
		for i, l := range a.Labels {
			if l == ([4]byte{}) {
				continue
			}
			mark := ""
			if l == s.Label {
				mark = "  (this device)"
			}
			fmt.Fprintf(&b, "%d  %s%s\n", i+1, hex.EncodeToString(l[:]), mark)
		}
		return b.String(), 0
	case cmd == "revoke" && len(args) == 1:
		n, err := strconv.Atoi(args[0])
		if err != nil {
			return "revoke <n>, see keys", 1
		}
		if !d.perDay.take("revoke:"+string(s.Acct[:]), 10) {
			return "too many revokes today, try again tomorrow", 1
		}
		if err := d.DB.Revoke(s.Acct, n); err != nil {
			return fail(err)
		}
		if a, ok := d.DB.Account(s.Acct); ok && a.PullUntil > 0 && a.PullKey == ([32]byte{}) {
			if err := d.syncBox(a); err != nil {
				return "revoked, but the mailbox could not be updated yet. Run: ssh " + d.Host + " status", 1
			}
			return "revoked. It held the pull key: new pull mail waits at the sender until another device runs: ssh " + d.Host + " pullkey", 0
		}
		return "revoked", 0
	}
	return "unknown command, see: ssh " + d.Host + " help", 1
}

func (d *SSHD) buy(arg string) (string, int) {
	q, msg := d.quote(arg)
	if q == nil {
		return msg, 1
	}
	return q.text(d.Host), 0
}

// buyQuote ist ein frisch erzeugter Gutschein mit allem, was zum Bezahlen angezeigt wird.
type buyQuote struct {
	voucher, addr, xmr, uri, qr string
}

func (q *buyQuote) text(host string) string {
	return fmt.Sprintf(`voucher:  %s
amount:   %s XMR (pay exactly this)
address:  %s
wallet:   %s
%s
Save the voucher somewhere safe now. It is the only proof of payment: we do not
store it before you redeem it, so we cannot show it to you again. After paying, wait about
6 minutes (3 confirmations), then:

  ssh %s redeem %s

Redeem within 90 days.`, q.voucher, q.xmr, q.addr, q.uri, q.qr, host, q.voucher)
}

// quote prüft das Paket und erzeugt einen Gutschein. nil mit Text, wenn es nicht geht.
func (d *SSHD) quote(arg string) (*buyQuote, string) {
	if d.Pay == nil {
		return nil, "sales are not open yet"
	}
	n, err := strconv.ParseUint(arg, 10, 32)
	if strings.EqualFold(arg, "pull") && d.Boxes != nil {
		n, err = uint64(pkgPull), nil
	}
	if err != nil || n == uint64(pkgPull) && d.Boxes == nil {
		return nil, "buy 20 or buy 100"
	}
	if n == uint64(pkgPull) && d.Pay.Prices.Now[pkgPull] == 0 {
		return nil, "pull is not on sale yet"
	}
	credits := int(n)
	if n == uint64(pkgPull) {
		credits = pullCredits
	}
	if !d.DB.CanSell(credits) || n == uint64(pkgPull) && !d.Boxes.CanSell(time.Now()) {
		return nil, "sold out for now, please try again later"
	}
	v, addr, amount, err := d.Pay.Quote(uint32(n))
	if err != nil {
		return nil, err.Error()
	}
	q := &buyQuote{voucher: v, addr: addr, xmr: fmtXMR(amount)}
	q.uri = "monero:" + addr + "?tx_amount=" + q.xmr
	if c, err := qrEncode([]byte(q.uri)); err == nil {
		q.qr = "\n" + c.String()
	}
	return q, ""
}

func (d *SSHD) redeem(pub []byte, v string) (string, int) {
	if d.Pay == nil {
		return "sales are not open yet", 1
	}
	v = strings.ToLower(v)
	if d.DB.VoucherUsed(v) {
		return ErrUsed.Error(), 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	now := time.Now()
	// Vor der Zahlungsprüfung, damit der Gutschein in diesen Fällen gültig bleibt
	if strings.HasPrefix(v, "p-") {
		if d.Boxes == nil {
			return "pull is not available", 1
		}
		if _, err := pullKeyOf(pub); err != nil {
			return err.Error(), 1
		}
		if s, err := d.DB.Whoami(pub); err == nil {
			a, ok := d.DB.Account(s.Acct)
			if (!s.Has || !ok || a.PullUntil == 0) && !d.Boxes.CanSell(now) {
				return "pull is full right now. Your voucher stays valid for 90 days, please try again later.", 1
			}
		}
	}
	credits, paid, err := d.Pay.Check(ctx, v, now)
	if err != nil {
		return err.Error(), 1
	}
	if strings.HasPrefix(v, "p-") {
		a, err := d.DB.RedeemPull(pub, v, pullCredits, pullDays, paid, now)
		if err != nil {
			return err.Error(), 1
		}
		d.syncBox(a) // scheitert das, holt es der nächste Pull-Befehl nach
		return fmt.Sprintf("credits: %d\npull until %s\nNext: ssh %s new --pull", a.Credits, day(a.PullUntil), d.Host), 0
	}
	a, err := d.DB.Redeem(pub, v, credits, paid, now)
	if err != nil {
		return err.Error(), 1
	}
	return fmt.Sprintf("credits: %d\nNext, confirm the address aliases should forward to:\n  ssh %s verify", a.Credits, d.Host), 0
}

// startVerify öffnet eine Bestätigung. Leeres Token mit Text, wenn es gerade nicht geht.
func (d *SSHD) startVerify(acct [32]byte) (token, code, msg string) {
	if !d.perDay.take("verify:"+string(acct[:]), 5) {
		return "", "", "too many confirmations today, try again tomorrow"
	}
	token, code, ok := d.Codes.NewVerify(acct)
	if !ok {
		return "", "", "two confirmations are already open, finish one or wait 30 minutes"
	}
	return token, code, ""
}

func day(d uint32) string { return time.Unix(int64(d)*86400, 0).UTC().Format("2006-01-02") }

// syncBox bringt das Postfach auf den Stand des Kontos (Ablauf, Schlüssel).
// syncBox liest das Konto frisch und unter einer Sperre: Zwei Sitzungen können so nicht mit altem Stand
// einen neueren überschreiben (etwa ein revoke den gerade gesetzten Schlüssel).
func (d *SSHD) syncBox(a *Account) error {
	if d.Boxes == nil {
		return nil
	}
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	cur, ok := d.DB.Account(a.ID)
	if !ok || cur.PullUntil == 0 {
		return nil
	}
	return d.Boxes.Sync(pullBox(cur.ID), cur.PullKey, cur.PullUntil)
}

// pull schreibt die wartenden Mails als tar auf stdout: <id>.age, Zeit = Ankunft. Eine Mail nach der
// anderen von der Platte, nie alle im Speicher. Gelöscht wird erst mit ack. Die Frist der Verbindung
// rückt nach jedem geschriebenen Stück um pullIdle vor, höchstens bis pullMax: Wer nicht liest, hält
// keinen der pullPulls Plätze.
func (d *SSHD) pull(ch ssh.Channel, pub []byte, extend func(time.Duration)) (string, int) {
	idle, end := time.Duration(pullIdle.Load()), time.Now().Add(time.Duration(pullMax.Load()))
	alive := func() { extend(min(idle, time.Until(end))) }
	alive()
	if d.Boxes == nil {
		return "pull is not available", 1
	}
	s, err := d.DB.Whoami(pub)
	if err != nil || !s.Has {
		return "no account for this key yet. Start with: ssh " + d.Host + " buy pull", 1
	}
	a, ok := d.DB.Account(s.Acct)
	if !ok || a.PullUntil == 0 {
		return errNoPull.Error(), 1
	}
	d.syncBox(a)
	tw := tar.NewWriter(progressWriter{ch, alive})
	err = d.Boxes.Pull(pullBox(a.ID), time.Now(), func(e pullEntry, data []byte) error {
		h := &tar.Header{Name: e.ID + ".age", Mode: 0o600, Size: int64(len(data)), ModTime: e.Time.UTC().Truncate(time.Second), Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	})
	if errors.Is(err, errPullBusy) {
		return err.Error(), 1
	}
	if err != nil || tw.Close() != nil {
		return "", 1
	}
	return "", 0
}

// ---------- Host-Schlüssel ----------

// LoadHostKeys lädt Ed25519- und ECDSA-Schlüssel aus dem Datenordner und legt fehlende an.
func LoadHostKeys(dir string) ([]ssh.Signer, error) {
	var out []ssh.Signer
	for _, name := range []string{"ssh_host_ed25519", "ssh_host_ecdsa"} {
		p := filepath.Join(dir, name)
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			var key any
			if name == "ssh_host_ed25519" {
				_, key, _ = ed25519.GenerateKey(rand.Reader)
			} else {
				key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			}
			blk, err := ssh.MarshalPrivateKey(key, "")
			if err != nil {
				return nil, err
			}
			b = pem.EncodeToMemory(blk)
			if err := os.WriteFile(p, b, 0o600); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		}
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, s)
	}
	return out, nil
}
