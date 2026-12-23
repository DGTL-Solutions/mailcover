// Package sshd is the SSH server with the user commands and the interactive wizard.
package sshd

// SSH service: the public key is the account. Every key is accepted, even without an
// account, so nobody outside learns which key has one. Exactly one command is allowed
// per connection (exec), the reply is text, the exit status 0 or 1.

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

	"github.com/DGTL-Solutions/mailcover/internal/appstore"
	"github.com/DGTL-Solutions/mailcover/internal/devicecheck"
	"github.com/DGTL-Solutions/mailcover/internal/dkim"
	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/pay"
	"github.com/DGTL-Solutions/mailcover/internal/pull"
	"github.com/DGTL-Solutions/mailcover/internal/qr"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

type SSHD struct {
	DB      *store.DB
	Pay     *pay.Pay // nil = no sales
	Codes   *limits.Codes
	Domain  string
	Host    string // ssh.mailcover.de, for the texts
	Version string
	Keys    []ssh.Signer
	Tor     bool               // behind Tor: everyone comes from 127.0.0.1, so limits are per key
	Boxes   *pull.Boxes        // pull mailboxes, nil = pull off
	Apple   *appstore.Verifier // in-app purchases from the iOS app, nil = not accepted
	API     string             // base URL of the HTTPS API for password managers, empty = no tokens
	Push    bool               // push notifications for pull mail can be sent (APNs is set up)
	Free    DeviceCheck        // free aliases once per iPhone, nil = none
	// PerDay counts the daily limits. Shared with the other SSH listener and the API, so that the
	// 20 new aliases a day hold for the account, whichever way it comes. nil = own counter.
	PerDay *limits.Window
	syncMu sync.Mutex

	MaxConns, MaxPerIP int
	NewPerMin          int // new connections per IP and minute

	once    sync.Once
	conf    *ssh.ServerConfig
	conns   chan struct{}
	mu      sync.Mutex
	perIP   map[string]int
	perMin  *limits.Window
	perHour *limits.Window
	perDay  *limits.Window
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
	d.perMin, d.perHour, d.perDay = limits.NewWindow(time.Minute), limits.NewWindow(time.Hour), d.PerDay
	if d.perDay == nil {
		d.perDay = limits.NewWindow(24 * time.Hour)
	}
	c := &ssh.ServerConfig{
		Config: ssh.Config{
			// Set explicitly, otherwise the library also offers SHA-1 algorithms
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519},
			Ciphers:      []string{ssh.CipherAES256GCM, ssh.CipherChaCha20Poly1305},
			MACs:         []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM},
		},
		PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoECDSA256},
		MaxAuthTries:            3,
		ServerVersion:           "SSH-2.0-mailcover",
		// Before the signature: the same answer for every key, only too short RSA keys are rejected
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !StrongKey(key) {
				return nil, errors.New("key too weak")
			}
			return &ssh.Permissions{}, nil
		},
		// The key only counts after the signature is verified. Only this value is read later
		// (CVE-2024-45337: the last offered key need not be the signed one).
		VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			return &ssh.Permissions{Extensions: map[string]string{"pub": string(key.Marshal())}}, nil
		},
	}
	for _, k := range d.Keys {
		c.AddHostKey(k)
	}
	d.conf = c
}

func StrongKey(key ssh.PublicKey) bool {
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

func (d *SSHD) accept(c net.Conn) {
	defer c.Close()
	select {
	case d.conns <- struct{}{}:
		defer func() { <-d.conns }()
	default:
		return
	}
	ip := limits.IPKey(c.RemoteAddr())
	if !d.Tor {
		if !d.perMin.Take(ip, d.NewPerMin) {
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
		// Over Tor everyone comes from 127.0.0.1: limits per key instead of per IP
		limitKey = "key:" + string(pub)
		if !d.perMin.Take("tor:"+string(pub), d.NewPerMin) {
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

// session waits for exactly one exec or shell. shell with a terminal starts the wizard,
// without a terminal it shows the help. Anything else: false.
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
				for r := range reqs { // e.g. window-change, not needed
					if r.WantReply {
						r.Reply(false, nil)
					}
				}
			}()
			d.wizard(ch, extend, pub, limitKey)
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		case "exec":
			var p struct{ Command string }
			if ssh.Unmarshal(r.Payload, &p) != nil || len(p.Command) > 16<<10 || !printable(p.Command) {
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
			out = strings.ReplaceAll(out, "\n", "\r\n") // with a terminal the client does not add CR itself
		}
		if code == 0 {
			ch.Write([]byte(out))
			// The note goes to stderr: stdout stays exactly the alias, so shortcuts can copy it as is
			note := ""
			if f := strings.Fields(cmd); len(f) > 0 && strings.EqualFold(f[0], "new") {
				note = aliasNote
			} else if len(f) > 0 && strings.EqualFold(f[0], "token") {
				note = d.tokenNote()
			}
			if pty {
				note = strings.ReplaceAll(note, "\n", "\r\n")
			}
			ch.Stderr().Write([]byte(note))
		} else {
			ch.Stderr().Write([]byte(out))
		}
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
		return
	}
}

// aliasNote is shown below every new alias. It is accurate: an account does not know its aliases, there is
// no list and no command that shows them. The alias itself is the key to its entry.
const aliasNote = `Save this alias somewhere safe now. We keep no list of your aliases,
so we cannot show it to you again or find it for you.
`

// tokenNote goes to stderr below a new API token, stdout stays exactly the token.
func (d *SSHD) tokenNote() string {
	return `This token is shown once. It creates aliases to this one address and can do nothing else.
Bitwarden: Generator, Username, Forwarded email alias, service addy.io,
  API key: the token, Email domain: ` + d.Domain + `, Server URL: ` + d.API + `
Remove it with: ssh ` + d.Host + ` keys, then revoke <n>
`
}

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
	free := ""
	if d.Free != nil {
		// The iOS app looks for this line before it offers them
		free = "  " + h + " free <token>        3 aliases once per iPhone (the app does this)\n"
	}
	return `mailcover: email aliases over SSH. Your SSH key is your account.

  ` + h + ` buy 100|500          voucher and Monero address (100 aliases €6.49, 500 aliases €12.99)
  ` + h + ` redeem <voucher>    add the credits to your account, creates it on first use
  ` + h + ` verify              confirm one of your addresses (up to 3)
  ` + h + ` new <address>       new alias that forwards to a confirmed address
  ` + h + ` off <alias>         delete an alias
  ` + h + ` status              credits, addresses, devices
  ` + h + ` forget <address>    remove a confirmed address
  ` + h + ` link [code]         add another device
  ` + h + ` keys | revoke <n>   list or remove devices and tokens
  ` + h + ` delete-account yes  delete the account with its credits, addresses and devices
  ` + h + ` token <address>     API token for password managers (Bitwarden), see mailcover.de
  ` + h + ` version             running build
` + free + `
Every alias and voucher is shown once. Save it: we keep no list and cannot look it up.

Pull, for mail that never leaves us in plain text (€30 a year, 20 aliases included):
  ` + h + ` buy pull            voucher for one year of pull
  ` + h + ` new --pull          new alias, mail is encrypted to your key on arrival
  ` + h + ` pull | ack <id>..   fetch encrypted mail (tar of .age files), then delete it
  ` + h + ` pullkey             encrypt new pull mail to this device's key
  ` + h + ` push <token>|off    notify the iPhone app of new pull mail (the app does this)
  mailcover sync ~/Mail     does both and decrypts into a Maildir
  Kept 72 hours at most. Needs an ed25519 key.
`
}

// run executes a command. Errors are returned as text with exit status 1.
func (d *SSHD) run(pub []byte, limitKey, line string) (string, int) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return d.help(), 0
	}
	cmd, args := strings.ToLower(f[0]), f[1:]
	fail := func(err error) (string, int) { return err.Error(), 1 }

	// Allowed without an account
	switch {
	case cmd == "help":
		return d.help(), 0
	case cmd == "version":
		return d.Version, 0
	case cmd == "buy" && len(args) == 1:
		return d.buy(args[0])
	case cmd == "free" && len(args) == 1 && d.Free != nil:
		if !d.perHour.Take("free:"+limitKey, 5) {
			return "too many attempts, try again in an hour", 1
		}
		return d.free(pub, args[0])
	case cmd == "redeem-apple" && len(args) == 1:
		if !d.perHour.Take("redeem:"+limitKey, 10) {
			return "too many attempts, try again in an hour", 1
		}
		return d.redeemApple(pub, args[0])
	case cmd == "redeem" && len(args) == 1:
		if !d.perHour.Take("redeem:"+limitKey, 10) {
			return "too many attempts, try again in an hour", 1
		}
		return d.redeem(pub, args[0])
	case cmd == "link" && len(args) == 1:
		if !d.perHour.Take("link:"+limitKey, 10) {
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
		return "no account for this key yet. Start with: ssh " + d.Host + " buy 100", 1
	}
	switch {
	case cmd == "status" && len(args) == 0:
		a, ok := d.DB.Account(s.Acct)
		if !ok {
			return fail(store.ErrNoAccount)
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
		out := fmt.Sprintf("credits:   %d\naddresses: %d of %d confirmed\ndevices:   %d of %d", a.Credits, addrs, store.MaxAddr, devs, store.MaxDev)
		if a.PullUntil > 0 {
			out += "\npull:      until " + day(a.PullUntil)
			if d.Boxes != nil {
				d.syncBox(a)
				size, n := d.Boxes.Usage(store.PullBox(a.ID))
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
		alias, err := d.perDay.NewAlias(limits.SSH, s.Acct, func() (string, error) {
			return d.DB.NewPullForAccount(s.Acct, time.Now())
		})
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
			return fail(store.ErrNoPull)
		}
		return fmt.Sprintf("deleted %d", d.Boxes.Ack(store.PullBox(a.ID), args)), 0
	case cmd == "push" && (len(args) == 1 || len(args) == 2 && args[1] == "sandbox") && d.Boxes != nil:
		return d.push(s, args)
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
		addr, ok := dkim.NormAddr(args[0])
		if !ok || strings.HasSuffix(addr, "@"+d.Domain) {
			return "not a valid address", 1
		}
		alias, err := d.perDay.NewAlias(limits.SSH, s.Acct, func() (string, error) {
			return d.DB.NewForAccount(s.Acct, addr)
		})
		if err != nil {
			return fail(err)
		}
		return alias + "@" + d.Domain, 0
	case (cmd == "off" || cmd == "forget") && !d.perHour.Take("change:"+string(s.Acct[:]), 60):
		return "too many changes, try again in an hour", 1
	case cmd == "off" && len(args) == 1:
		a, ok := store.NormalizeAlias(args[0])
		if !ok {
			return fail(store.ErrUnknown)
		}
		if err := d.DB.OffForAccount(s.Acct, a); err != nil {
			return fail(err)
		}
		return "deleted", 0
	case cmd == "forget" && len(args) == 1:
		addr, ok := dkim.NormAddr(args[0])
		if !ok {
			return "not a valid address", 1
		}
		if err := d.DB.Forget(s.Acct, addr); err != nil {
			return fail(err)
		}
		return "forgotten. Aliases to this address keep forwarding until deleted by the recipient (stop address).", 0
	case cmd == "link" && len(args) == 0:
		if !d.perDay.Take("link-new:"+string(s.Acct[:]), 10) {
			return "too many link codes today, try again tomorrow", 1
		}
		return fmt.Sprintf("On the new device, within 10 minutes:\n  ssh %s link %s", d.Host, d.Codes.NewLink(s.Acct, s.Label)), 0
	case cmd == "token" && len(args) == 1:
		if d.API == "" {
			return "API tokens are not available here", 1
		}
		addr, ok := dkim.NormAddr(args[0])
		if !ok || strings.HasSuffix(addr, "@"+d.Domain) {
			return "not a valid address", 1
		}
		if !d.perDay.Take("token:"+string(s.Acct[:]), 5) {
			return "5 new tokens per day, try again tomorrow", 1
		}
		tok, err := d.DB.NewToken(s.Acct, s.Label, addr)
		if err != nil {
			return fail(err)
		}
		return tok, 0
	case cmd == "keys" && len(args) == 0:
		a, ok := d.DB.Account(s.Acct)
		if !ok {
			return fail(store.ErrNoAccount)
		}
		var b strings.Builder
		for i, l := range a.Labels {
			if l == ([4]byte{}) {
				continue
			}
			mark := ""
			if l == s.Label {
				mark = "  (this device)"
			} else if a.IsToken(i + 1) {
				mark = "  (API token)"
			}
			fmt.Fprintf(&b, "%d  %s%s\n", i+1, hex.EncodeToString(l[:]), mark)
		}
		return b.String(), 0
	case cmd == "revoke" && len(args) == 1:
		n, err := strconv.Atoi(args[0])
		if err != nil {
			return "revoke <n>, see keys", 1
		}
		if !d.perDay.Take("revoke:"+string(s.Acct[:]), 10) {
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
	case cmd == "delete-account" && len(args) == 1 && strings.ToLower(args[0]) == "yes":
		a, ok := d.DB.Account(s.Acct)
		if !ok {
			return fail(store.ErrNoAccount)
		}
		if err := d.DB.DeleteAccount(s.Acct); err != nil {
			return fail(err)
		}
		if d.Boxes != nil && a.PullUntil > 0 {
			d.syncMu.Lock()
			defer d.syncMu.Unlock()
			// Expired long ago: the next sweep deletes the mailbox with everything in it
			if err := d.Boxes.Sync(store.PullBox(s.Acct), [32]byte{}, 0); err != nil {
				return "account deleted. The pull mailbox is deleted when its time is up", 0
			}
		}
		return "account deleted. Aliases you did not delete keep forwarding", 0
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

// buyQuote is a freshly generated voucher with everything shown for paying.
type buyQuote struct {
	voucher, addr, xmr, uri, qr string
}

func (q *buyQuote) rateNote() string {
	if !strings.HasPrefix(q.voucher, "m-") {
		return ""
	}
	return "Pay within 720 blocks (about one day). Later payments use the rate at redemption.\n"
}

func (q *buyQuote) text(host string) string {
	return q.rateNote() + fmt.Sprintf(`voucher:  %s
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

// quote checks the package and generates a voucher. nil with a text if that is not possible.
func (d *SSHD) quote(arg string) (*buyQuote, string) {
	if d.Pay == nil {
		return nil, "sales are not open yet"
	}
	n, err := strconv.ParseUint(arg, 10, 32)
	if strings.EqualFold(arg, "pull") && d.Boxes != nil {
		n, err = uint64(pay.PkgPull), nil
	}
	if err != nil || n == uint64(pay.PkgPull) && d.Boxes == nil {
		return nil, "buy 100 or buy 500"
	}
	if n == uint64(pay.PkgPull) && d.Pay.Prices.Now[pay.PkgPull] == 0 {
		return nil, "pull is not on sale yet"
	}
	credits := int(n)
	if n == uint64(pay.PkgPull) {
		credits = pull.Credits
	}
	if !d.DB.CanSell(credits) || n == uint64(pay.PkgPull) && !d.Boxes.CanSell(time.Now()) {
		return nil, "sold out for now, please try again later"
	}
	v, addr, amount, err := d.Pay.Quote(uint32(n))
	if err != nil {
		return nil, err.Error()
	}
	q := &buyQuote{voucher: v, addr: addr, xmr: pay.FormatXMR(amount)}
	q.uri = "monero:" + addr + "?tx_amount=" + q.xmr
	if c, err := qr.Encode([]byte(q.uri)); err == nil {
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
		return store.ErrUsed.Error(), 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	now := time.Now()
	// Before the payment check, so the voucher stays valid in these cases
	if strings.HasPrefix(v, "p-") {
		if d.Boxes == nil {
			return "pull is not available", 1
		}
		if _, err := store.PullKeyOf(pub); err != nil {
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
		a, err := d.DB.RedeemPull(pub, v, pull.Credits, pull.Days, paid, now)
		if err != nil {
			return err.Error(), 1
		}
		d.syncBox(a) // if this fails, the next pull command catches up
		return fmt.Sprintf("credits: %d\npull until %s\nNext: ssh %s new --pull", a.Credits, day(a.PullUntil), d.Host), 0
	}
	a, err := d.DB.Redeem(pub, v, credits, paid, now)
	if err != nil {
		return err.Error(), 1
	}
	return fmt.Sprintf("credits: %d\nNext, confirm the address aliases should forward to:\n  ssh %s verify", a.Credits, d.Host), 0
}

// DeviceCheck marks an iPhone as served, or says that it was already (devicecheck.Client).
type DeviceCheck interface{ Claim(token string) error }

// free gives a new account its free aliases, once per iPhone. The checks that can fail come before Apple's
// mark, so that nobody loses the offer to a refusal.
func (d *SSHD) free(pub []byte, token string) (string, int) {
	if d.DB.HasAccount(pub) {
		return "free aliases are only for new accounts", 1
	}
	if !d.DB.CanSell(store.FreeCredits) {
		return "no free aliases right now, please try again later", 1
	}
	switch err := d.Free.Claim(token); {
	case errors.Is(err, devicecheck.ErrUsed), errors.Is(err, devicecheck.ErrInvalid):
		return err.Error(), 1
	case err != nil:
		fmt.Fprintln(os.Stderr, "free:", err)
		return "Apple cannot be reached, please try again later", 1
	}
	a, err := d.DB.GrantFree(pub)
	if err != nil {
		return err.Error(), 1
	}
	return fmt.Sprintf("credits: %d", a.Credits), 0
}

// redeemApple credits an in-app purchase from the iOS app: the transaction as Apple signed it. It is recorded as
// used under its transaction ID, like a voucher, without a link to the account. The app finishes the purchase with
// Apple only after this succeeded (or failed for good), so a purchase made while sold out is redeemed later.
func (d *SSHD) redeemApple(pub []byte, jws string) (string, int) {
	if d.Apple == nil {
		return "App Store purchases are not accepted here", 1
	}
	now := time.Now()
	p, err := d.Apple.Verify(jws, now)
	if errors.Is(err, appstore.ErrInvalid) {
		return appstore.ErrInvalid.Error(), 1
	}
	if err != nil {
		return err.Error(), 1
	}
	voucher := "apple:" + p.TransactionID
	if d.DB.VoucherUsed(voucher) {
		return "this purchase was already redeemed", 1
	}
	if p.Pull {
		return d.redeemApplePull(pub, voucher, now)
	}
	if !d.DB.CanSell(int(p.Credits)) {
		return "sold out for now, please try again later", 1
	}
	a, err := d.DB.Redeem(pub, voucher, p.Credits, 0, now)
	if errors.Is(err, store.ErrUsed) {
		return "this purchase was already redeemed", 1
	}
	if err != nil {
		return err.Error(), 1
	}
	return fmt.Sprintf("credits: %d", a.Credits), 0
}

// redeemApplePull adds a pull year bought through Apple, the same as a pull voucher. Refusals here are temporary
// (full, wrong key type): the app keeps the purchase open and sends it again.
func (d *SSHD) redeemApplePull(pub []byte, voucher string, now time.Time) (string, int) {
	if d.Boxes == nil {
		return "pull is not available", 1
	}
	if _, err := store.PullKeyOf(pub); err != nil {
		return err.Error(), 1
	}
	if s, err := d.DB.Whoami(pub); err == nil {
		a, ok := d.DB.Account(s.Acct)
		if (!s.Has || !ok || a.PullUntil == 0) && !d.Boxes.CanSell(now) {
			return "pull is full right now, please try again later", 1
		}
	}
	if !d.DB.CanSell(pull.Credits) {
		return "sold out for now, please try again later", 1
	}
	a, err := d.DB.RedeemPull(pub, voucher, pull.Credits, pull.Days, 0, now)
	if errors.Is(err, store.ErrUsed) {
		return "this purchase was already redeemed", 1
	}
	if err != nil {
		return err.Error(), 1
	}
	d.syncBox(a) // if this fails, the next pull command catches up
	return fmt.Sprintf("credits: %d\npull until %s", a.Credits, day(a.PullUntil)), 0
}

// push registers this device for notifications about new pull mail, or removes the registration. Only the device
// that holds the pull key can read the mail, so only it can be told about it. The token is stored sealed in the
// mailbox (pull.Boxes.SetPush) and goes when the pull key changes.
func (d *SSHD) push(s store.Session, args []string) (string, int) {
	if !d.Push {
		return "push notifications are not available", 1
	}
	if !d.perHour.Take("push:"+string(s.Acct[:]), 20) {
		return "too many attempts, try again in an hour", 1
	}
	a, ok := d.DB.Account(s.Acct)
	if !ok || a.PullUntil == 0 {
		return store.ErrNoPull.Error(), 1
	}
	box := store.PullBox(a.ID)
	if args[0] == "off" && len(args) == 1 {
		if err := d.Boxes.ClearPush(box); err != nil {
			return "try again in a minute", 1
		}
		return "push off", 0
	}
	token, err := hex.DecodeString(args[0])
	if err != nil || len(token) == 0 || len(token) > pull.MaxPushToken {
		return "not a valid device token", 1
	}
	if a.PullKey == ([32]byte{}) || a.PullLabel != s.Label {
		return "only the device that holds the pull key gets notifications. Make this one it first: ssh " + d.Host + " pullkey", 1
	}
	if err := d.syncBox(a); err != nil {
		return "try again in a minute", 1
	}
	if err := d.Boxes.SetPush(box, a.PullKey, pull.Push{Token: token, Sandbox: len(args) == 2}); err != nil {
		return "try again in a minute", 1
	}
	return "push on", 0
}

// startVerify opens a confirmation. Empty token with a text if that is not possible right now.
func (d *SSHD) startVerify(acct [32]byte) (token, code, msg string) {
	if !d.perDay.Take("verify:"+string(acct[:]), 5) {
		return "", "", "too many confirmations today, try again tomorrow"
	}
	token, code, ok := d.Codes.NewVerify(acct)
	if !ok {
		return "", "", "two confirmations are already open, finish one or wait 30 minutes"
	}
	return token, code, ""
}

func day(d uint32) string { return time.Unix(int64(d)*86400, 0).UTC().Format("2006-01-02") }

// syncBox brings the mailbox up to date with the account (expiry, key).
// syncBox reads the account fresh and under a lock: so two sessions cannot overwrite a newer state
// with an older one (e.g. a revoke overwriting the key that was just set).
func (d *SSHD) syncBox(a *store.Account) error {
	if d.Boxes == nil {
		return nil
	}
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	cur, ok := d.DB.Account(a.ID)
	if !ok || cur.PullUntil == 0 {
		return nil
	}
	return d.Boxes.Sync(store.PullBox(cur.ID), cur.PullKey, cur.PullUntil)
}

// pull writes the waiting mails as tar to stdout: <id>.age, time = arrival. One mail after the
// other from disk, never all in memory. Deletion happens only with ack. The connection deadline
// moves forward by pull.IdleTimeout after every chunk written, at most until pull.MaxDuration: whoever does not read
// holds none of the pull.MaxPulls slots.
func (d *SSHD) pull(ch ssh.Channel, pub []byte, extend func(time.Duration)) (string, int) {
	idle, end := time.Duration(pull.IdleTimeout.Load()), time.Now().Add(time.Duration(pull.MaxDuration.Load()))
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
		return store.ErrNoPull.Error(), 1
	}
	d.syncBox(a)
	tw := tar.NewWriter(pull.ProgressWriter{W: ch, OK: alive})
	err = d.Boxes.Pull(store.PullBox(a.ID), time.Now(), func(e pull.Entry, data []byte) error {
		h := &tar.Header{Name: e.ID + ".age", Mode: 0o600, Size: int64(len(data)), ModTime: e.Time.UTC().Truncate(time.Second), Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	})
	if errors.Is(err, pull.ErrBusy) {
		return err.Error(), 1
	}
	if err != nil || tw.Close() != nil {
		return "", 1
	}
	return "", 0
}

// ---------- Host keys ----------

// LoadHostKeys loads Ed25519 and ECDSA keys from the data directory and creates missing ones.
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
