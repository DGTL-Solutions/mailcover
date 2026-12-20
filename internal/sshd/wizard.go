package sshd

// Guided flow for "ssh ssh.mailcover.de" without a command in a terminal: pick a package, pay,
// wait for the confirmations, confirm an address, create the first alias. It calls the same
// functions as the individual commands, with the same limits. Nothing extra is stored.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/DGTL-Solutions/mailcover/internal/pay"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

const (
	wizardMax    = 30               // concurrent wizards, well below MaxConns
	wizardPerKey = 2                // concurrent wizards per IP (over Tor: per key)
	wizardTime   = time.Hour        // none runs longer, not even while waiting for payment
	wizardIdle   = 15 * time.Minute // without input or progress
)

var errAbort = errors.New("aborted")

// wizardPayPoll: how often the wizard asks the wallets while it waits for the payment.
var wizardPayPoll = 15 * time.Second

// tty is a channel with a pseudo-terminal on the client. The client then sends each key separately
// and displays nothing itself: echo, backspace and line endings are done by the server.
// After end every input and every wait aborts, and the connection is no longer extended.
type tty struct {
	ch   ssh.Channel
	in   chan byte
	done chan struct{} // closed when the wizard is done: the read goroutine must not block anymore
	end  time.Time
	ext  func(time.Duration)
}

func newTTY(ch ssh.Channel, extend func(time.Duration), end time.Time) *tty {
	t := &tty{ch: ch, in: make(chan byte, 256), done: make(chan struct{}), end: end, ext: extend}
	go func() {
		defer close(t.in)
		buf := make([]byte, 256)
		for {
			n, err := ch.Read(buf)
			for _, b := range buf[:n] {
				select {
				case <-t.done:
					return
				default:
				}
				select {
				case t.in <- b:
				case <-t.done:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return t
}

// close stops the read goroutine, even if the client keeps sending.
func (t *tty) close() { close(t.done) }

// extend extends the connection, at most until end.
func (t *tty) extend(d time.Duration) { t.ext(min(d, time.Until(t.end))) }

func (t *tty) expired() bool { return !time.Now().Before(t.end) }

// say writes text, line endings as CRLF.
func (t *tty) say(s string) {
	t.ch.Write([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
}

// ask reads a line with echo. Ctrl-C, Ctrl-D or end of connection: errAbort.
func (t *tty) ask(prompt string) (string, error) {
	t.say(prompt)
	var line []byte
	idle := time.NewTimer(wizardIdle)
	defer idle.Stop()
	for {
		if t.expired() {
			t.say("\n")
			return "", errAbort
		}
		select {
		case <-idle.C:
			return "", errAbort
		case b, ok := <-t.in:
			if !ok {
				return "", errAbort
			}
			t.extend(wizardIdle + time.Minute)
			switch {
			case b == 3 || b == 4:
				t.say("\n")
				return "", errAbort
			case b == '\r' || b == '\n':
				t.say("\n")
				return strings.TrimSpace(string(line)), nil
			case b == 0x7f || b == 8:
				if len(line) > 0 {
					line = line[:len(line)-1]
					t.say("\b \b")
				}
			case b == 0x1b:
				t.skipEscape()
			case b >= 0x20 && b < 0x7f && len(line) < 254:
				line = append(line, b)
				t.ch.Write([]byte{b})
			}
		}
	}
}

// skipEscape skips a control sequence such as the arrow keys (ESC [ … final byte).
func (t *tty) skipEscape() {
	for i := 0; i < 8; i++ {
		select {
		case b, ok := <-t.in:
			if !ok || (i > 0 || b != '[') && b >= 0x40 && b <= 0x7e {
				return
			}
		case <-time.After(50 * time.Millisecond):
			return
		}
	}
}

// wait spins a spinner with label until poll reports done. poll runs immediately and then every every.
// Ctrl-C or q aborts.
func (t *tty) wait(every time.Duration, poll func() (label string, done bool)) error {
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	label, done := poll()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	next := time.Now().Add(every)
	start := time.Now()
	for i := 0; !done; i++ {
		if t.expired() {
			t.say("\r\x1b[K")
			return errAbort
		}
		el := time.Since(start).Round(time.Second)
		t.say(fmt.Sprintf("\r\x1b[K%s %s  %s", frames[i%len(frames)], label, el))
		select {
		case b, ok := <-t.in:
			if !ok || b == 3 || b == 4 || b == 'q' {
				t.say("\r\x1b[K")
				return errAbort
			}
		case <-tick.C:
		}
		if time.Now().After(next) {
			t.extend(wizardIdle)
			label, done = poll()
			next = time.Now().Add(every)
		}
	}
	t.say("\r\x1b[K")
	return nil
}

const (
	ansiBold  = "\x1b[1m"
	ansiGreen = "\x1b[32m"
	ansiRed   = "\x1b[31m"
	ansiReset = "\x1b[0m"
)

func okLine(s string) string  { return ansiGreen + "✓" + ansiReset + " " + s + "\n" }
func badLine(s string) string { return ansiRed + "✗" + ansiReset + " " + s + "\n" }

var (
	wizards   atomic.Int32
	wizMu     sync.Mutex
	wizardsBy = map[string]int{}
)

// wizardSlot takes a slot, globally and per limitKey. The returned func frees it, nil: no slot.
func wizardSlot(limitKey string) func() {
	if wizards.Add(1) > wizardMax {
		wizards.Add(-1)
		return nil
	}
	wizMu.Lock()
	defer wizMu.Unlock()
	if wizardsBy[limitKey] >= wizardPerKey {
		wizards.Add(-1)
		return nil
	}
	wizardsBy[limitKey]++
	return func() {
		wizMu.Lock()
		if wizardsBy[limitKey]--; wizardsBy[limitKey] <= 0 {
			delete(wizardsBy, limitKey)
		}
		wizMu.Unlock()
		wizards.Add(-1)
	}
}

// wizard guides through purchase, confirmation and the first alias, and then shows a menu.
func (d *SSHD) wizard(ch ssh.Channel, extend func(time.Duration), pub []byte, limitKey string) {
	t := newTTY(ch, extend, time.Now().Add(wizardTime))
	defer t.close()
	free := wizardSlot(limitKey)
	if free == nil {
		t.say("Busy right now. The commands still work:\n\n" + d.help())
		return
	}
	defer free()
	t.extend(wizardIdle + time.Minute) // only once we have a slot: rejected ones end after the usual 30 s
	t.say("\n" + ansiBold + "mailcover" + ansiReset + "  email aliases we know nothing about\n\n")
	skipVerify := false
	for !t.expired() {
		s, err := d.DB.Whoami(pub)
		if err != nil {
			t.say(badLine(err.Error()))
			return
		}
		var a *store.Account
		if s.Has {
			a, _ = d.DB.Account(s.Acct)
		}
		switch {
		case a == nil:
			if err = d.wizKeyCheck(t); err == nil {
				err = d.wizBuy(t, pub, "No account for this key yet. Pick a package:")
			}
		case a.PullUntil == 0 && addrCount(a) == 0 && !skipVerify:
			if err = d.wizVerify(t, pub, s.Acct); err == nil {
				err = d.wizNew(t, pub, limitKey)
			}
			skipVerify = true
		default:
			err = d.wizMenu(t, pub, limitKey, a)
		}
		if errors.Is(err, errAbort) {
			t.say("Bye.\n")
			return
		}
	}
}

// keySetup is what a new user runs to get a key that is used for mailcover only.
const keySetup = `  ssh-keygen -t ed25519 -f ~/.ssh/mailcover
  printf 'Host %s\n  IdentityFile ~/.ssh/mailcover\n  IdentitiesOnly yes\n' >> ~/.ssh/config
`

// wizKeyCheck asks before the first purchase whether this key is used for mailcover only. The
// account is the key: one that is also on GitHub or on servers can tie the account to a person.
// The server cannot tell, so it asks. Nothing is stored.
func (d *SSHD) wizKeyCheck(t *tty) error {
	t.say("Your SSH key is your account. Use a key you use nowhere else: a key that is also\n" +
		"on GitHub or on your servers can tie this account to you. To make one:\n\n" +
		fmt.Sprintf(keySetup, d.Host) + "\nThen connect again.\n\n")
	c, err := t.ask("Is this key only for mailcover? [y/N] ")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToLower(c), "y") {
		t.say(fmt.Sprintf("\nMake one with the two commands above, then run: ssh %s\n", d.Host))
		return errAbort
	}
	t.say("\n")
	return nil
}

func addrCount(a *store.Account) int {
	n := 0
	for _, h := range a.Addr {
		if h != ([16]byte{}) {
			n++
		}
	}
	return n
}

func (d *SSHD) wizBuy(t *tty, pub []byte, head string) error {
	pull := d.Boxes != nil && d.Pay != nil && d.Pay.Prices.Now[pay.PkgPull] != 0
	t.say(head + "\n\n  1  100 aliases      €6.49\n  2  500 aliases      €12.99\n")
	if pull {
		t.say("  3  pull, one year   €30   (mail encrypted to your key, you fetch it)\n")
	}
	t.say("  q  quit\n\n")
	var arg string
	for arg == "" {
		c, err := t.ask("> ")
		if err != nil {
			return err
		}
		switch {
		case c == "1":
			arg = "100"
		case c == "2":
			arg = "500"
		case c == "3" && pull:
			arg = "pull"
		case c == "q":
			return errAbort
		}
	}
	q, msg := d.quote(arg)
	if q == nil {
		t.say(badLine(msg))
		return errAbort
	}
	t.say(q.rateNote())
	t.say(fmt.Sprintf("\nScan this with your Monero wallet, or pay %s%s XMR%s to:\n%s\n%s\n", ansiBold, q.xmr, ansiReset, q.addr, q.qr))
	t.say(fmt.Sprintf("Your voucher: %s%s%s\nSave it now. It is the only proof of payment. If you close this window,\nredeem it later with: ssh %s redeem %s\n\n", ansiBold, q.voucher, ansiReset, d.Host, q.voucher))

	var result string
	err := t.wait(wizardPayPoll, func() (string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		conf, err := d.Pay.Progress(ctx, q.voucher)
		cancel()
		switch {
		case err != nil:
			return "Waiting for the wallets", false
		case conf == 0:
			return "Waiting for your payment", false
		case conf < pay.MinConf:
			return fmt.Sprintf("Payment seen, confirming %d/%d", conf, pay.MinConf), false
		}
		out, code := d.redeem(pub, q.voucher)
		if code != 0 {
			return out, false // e.g.: too little, send the rest to the same address
		}
		result = out
		return "", true
	})
	if err != nil {
		t.say(fmt.Sprintf("\nStopped. Your voucher stays valid for 90 days:\n  ssh %s redeem %s\n", d.Host, q.voucher))
		return err
	}
	credits, _, _ := strings.Cut(result, "\n")
	t.say(okLine("Paid. " + strings.TrimPrefix(credits, "credits: ") + " credits on your account.\n"))
	return nil
}

func (d *SSHD) wizVerify(t *tty, pub []byte, acct [32]byte) error {
	a, found := d.DB.Account(acct)
	if !found {
		return errAbort
	}
	before := addrCount(a)
	for {
		// Before each token: does the key still belong to this account (revoke during the session)?
		if s, err := d.DB.Whoami(pub); err != nil || !s.Has || s.Acct != acct {
			return errAbort
		}
		token, code, msg := d.startVerify(acct)
		if token == "" {
			t.say(badLine(msg))
			return nil
		}
		t.say(fmt.Sprintf(`Now confirm the address your aliases should forward to.
Send one email from that address, within 30 minutes:

  to:       %sv-%s@%s%s
  subject:  %smailcover %s%s

Nothing else in the subject. The text does not matter.

`, ansiBold, token, d.Domain, ansiReset, ansiBold, code, ansiReset))
		var confirmed bool
		err := t.wait(2*time.Second, func() (string, bool) {
			if a, ok := d.DB.Account(acct); ok && addrCount(a) > before {
				confirmed = true
				return "", true
			}
			if !d.Codes.HasVerify(token) {
				// The token is gone before the address is stored (the hash is slow on purpose)
				for range 20 {
					time.Sleep(250 * time.Millisecond)
					if a, ok := d.DB.Account(acct); ok && addrCount(a) > before {
						confirmed = true
						break
					}
				}
				return "", true
			}
			return "Waiting for your email", false
		})
		if err != nil {
			return err
		}
		if confirmed {
			t.say(okLine("Address confirmed.\n"))
			return nil
		}
		t.say(badLine("That email was not accepted. It has to come from the address itself, with exactly\n  this subject, and be signed by your provider (DKIM). Gmail, Outlook and most others do that."))
		c, err := t.ask("Try again? [Y/n] ")
		if err != nil || strings.HasPrefix(strings.ToLower(c), "n") {
			return err
		}
	}
}

func (d *SSHD) wizNew(t *tty, pub []byte, limitKey string) error {
	addr, err := t.ask("Forward a new alias to which confirmed address? ")
	if err != nil || addr == "" {
		return err
	}
	return d.wizAlias(t, pub, limitKey, "new "+addr)
}

func (d *SSHD) wizAlias(t *tty, pub []byte, limitKey, cmd string) error {
	out, code := d.run(pub, limitKey, cmd)
	if code != 0 {
		t.say(badLine(out))
		return nil
	}
	t.say("\nYour new alias:\n\n  " + ansiBold + out + ansiReset + "\n\n" + aliasNote + "\n")
	return nil
}

func (d *SSHD) wizMenu(t *tty, pub []byte, limitKey string, a *store.Account) error {
	pull := a.PullUntil > 0
	t.say(fmt.Sprintf("Credits %d, addresses %d of %d confirmed", a.Credits, addrCount(a), store.MaxAddr))
	if pull {
		t.say(", pull until " + day(a.PullUntil))
	}
	type item struct {
		label string
		do    func() error
	}
	items := []item{{"new alias", func() error { return d.wizNew(t, pub, limitKey) }}}
	if pull {
		items = append(items, item{"new pull alias", func() error { return d.wizAlias(t, pub, limitKey, "new --pull") }})
	}
	items = append(items,
		item{"confirm an address", func() error { return d.wizVerify(t, pub, a.ID) }},
		item{"buy more", func() error { return d.wizBuy(t, pub, "Pick a package:") }},
		item{"status", func() error {
			out, _ := d.run(pub, limitKey, "status")
			t.say(out + "\n\n")
			return nil
		}},
		item{"all commands", func() error { t.say(d.help() + "\n"); return nil }},
	)
	t.say("\n\n")
	for i, it := range items {
		t.say(fmt.Sprintf("  %d  %s\n", i+1, it.label))
	}
	t.say("  q  quit\n\n")
	for {
		c, err := t.ask("> ")
		if err != nil {
			return err
		}
		if c == "q" {
			return errAbort
		}
		if n, err := strconv.Atoi(c); err == nil && n >= 1 && n <= len(items) {
			return items[n-1].do()
		}
	}
}
