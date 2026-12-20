package sshd

import (
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/DGTL-Solutions/mailcover/internal/pay"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

// screen collects what the wizard writes, without colors.
type screen struct {
	mu  sync.Mutex
	buf strings.Builder
}

var reANSI = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Write(p)
	return len(p), nil
}

func (s *screen) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return reANSI.ReplaceAllString(s.buf.String(), "")
}

// expect waits until want is on the screen and returns everything up to it.
func (s *screen) expect(t *testing.T, want string) string {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if out := s.text(); strings.Contains(out, want) {
			return out
		}
	}
	t.Fatalf("%q never came, screen:\n%s", want, s.text())
	return ""
}

func TestWizard(t *testing.T) {
	wizardPayPoll = 50 * time.Millisecond
	f := newFlow(t)
	dev := testutil.NewDevice()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "any", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.Signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, _ := c.NewSession()
	scr := &screen{}
	s.Stdout = scr
	in, _ := s.StdinPipe()
	if err := s.RequestPty("xterm", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	key := func(s string) { io.WriteString(in, s) }

	// New account: asked about the key first
	scr.expect(t, "Is this key only for mailcover?")
	key("y\r")
	// Buy: choice, QR, wait, redeemed automatically
	scr.expect(t, "Pick a package")
	key("7\r") // invalid, asks again
	key("1\r")
	out := scr.expect(t, "redeem it later with")
	v := regexp.MustCompile(`m-[a-z2-7]{84}`).FindString(out)
	if v == "" || !strings.Contains(out, "0.016225 XMR") || !strings.Contains(out, "█") {
		t.Fatal(out)
	}
	scr.expect(t, "Waiting for your payment")
	f.pay(v, 16_225_000_000, 999) // 1 confirmation
	scr.expect(t, "confirming 1/3")
	f.pay(v, 16_225_000_000, 980)
	scr.expect(t, "Paid. 100 credits")

	// Confirm: rejected mail, again, then correct
	out = scr.expect(t, "Waiting for your email")
	m := reVerify.FindAllStringSubmatch(out, -1)
	if len(m) != 1 {
		t.Fatal(out)
	}
	if c := f.mail("alice@example.com", m[0][1], testutil.SignedMail(t, "alice@example.com", m[0][1], "mailcover wrong")); c != 550 {
		t.Fatalf("wrong subject: %d", c)
	}
	scr.expect(t, "Try again?")
	key("\r")
	for len(m) < 2 {
		m = reVerify.FindAllStringSubmatch(scr.text(), -1)
		time.Sleep(20 * time.Millisecond)
	}
	if c := f.mail("alice@example.com", m[1][1], testutil.SignedMail(t, "alice@example.com", m[1][1], m[1][2])); c != 250 {
		t.Fatalf("confirmation: %d", c)
	}
	scr.expect(t, "Address confirmed")

	// First alias
	scr.expect(t, "which confirmed address?")
	key("alicx\x7f\x7fce@example.com\r") // with backspace
	out = scr.expect(t, "Save this alias")
	_, after, _ := strings.Cut(out, "Your new alias:")
	alias := regexp.MustCompile(`[a-z2-7]{26}@mailcover\.test`).FindString(after)
	if alias == "" {
		t.Fatal(out)
	}
	if code := f.mail("shop@shop.example", alias, "Subject: hi\n\nx\n"); code != 250 {
		t.Fatalf("to the alias: %d", code)
	}

	// Menu, status, end
	scr.expect(t, "Credits 99, addresses 1 of 3")
	key("4\r") // status
	scr.expect(t, "credits:   99")
	key("q\r")
	scr.expect(t, "Bye.")
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(scr.text(), "\n") && strings.Count(scr.text(), "\r\n") < strings.Count(scr.text(), "\n") {
		t.Fatal("line ending without CR")
	}
}

// Without a terminal "ssh host" sticks to the help.
func TestShellWithoutPTY(t *testing.T) {
	f := newFlow(t)
	if out := f.must(testutil.NewDevice(), ""); !strings.Contains(out, "buy 100|500") {
		t.Fatal(out)
	}
}

// pipeChan is an ssh.Channel made from a pipe: the test writes to w, the wizard reads.
type pipeChan struct {
	r *io.PipeReader
	io.Writer
}

func (p pipeChan) Read(b []byte) (int, error)                     { return p.r.Read(b) }
func (p pipeChan) Close() error                                   { return p.r.Close() }
func (p pipeChan) CloseWrite() error                              { return nil }
func (p pipeChan) SendRequest(string, bool, []byte) (bool, error) { return false, nil }
func (p pipeChan) Stderr() io.ReadWriter                          { return nil }

// Even while waiting for the payment the wizard ends after wizardTime, and the connection is not
// extended beyond that. Before, a wait kept the connection open indefinitely.
func TestWizardDeadline(t *testing.T) {
	r, _ := io.Pipe()
	var mu sync.Mutex
	var longest time.Duration
	ext := func(d time.Duration) {
		mu.Lock()
		longest = max(longest, d)
		mu.Unlock()
	}
	tt := newTTY(pipeChan{r, io.Discard}, ext, time.Now().Add(300*time.Millisecond))
	defer tt.close()
	start := time.Now()
	err := tt.wait(10*time.Millisecond, func() (string, bool) { return "waiting", false })
	if err != errAbort || time.Since(start) > 2*time.Second {
		t.Fatalf("wait: %v after %v", err, time.Since(start))
	}
	if _, err := tt.ask("> "); err != errAbort {
		t.Fatalf("ask after expiry: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if longest > 300*time.Millisecond {
		t.Fatalf("connection extended until %v, beyond the end", longest)
	}
}

// If the client keeps sending after the end, the read goroutine does not get stuck.
func TestWizardReaderStops(t *testing.T) {
	r, w := io.Pipe()
	tt := newTTY(pipeChan{r, io.Discard}, func(time.Duration) {}, time.Now().Add(time.Hour))
	tt.close()
	go w.Write(make([]byte, 4096)) // more than the buffer of t.in
	defer w.Close()
	// The goroutine gives up and closes t.in: at most the buffer still arrives, not everything
	n := 0
	for deadline := time.After(2 * time.Second); ; n++ {
		select {
		case _, ok := <-tt.in:
			if !ok {
				if n >= 4096 {
					t.Fatalf("still read everything after the end: %d", n)
				}
				return
			}
		case <-deadline:
			t.Fatal("read goroutine blocked")
		}
	}
}

func TestWizardSlots(t *testing.T) {
	var free []func()
	for range wizardPerKey {
		f := wizardSlot("ip:a")
		if f == nil {
			t.Fatal("no slot")
		}
		free = append(free, f)
	}
	if wizardSlot("ip:a") != nil {
		t.Fatal("more than wizardPerKey per IP")
	}
	f := wizardSlot("ip:b")
	if f == nil {
		t.Fatal("other IP rejected")
	}
	f()
	for _, f := range free {
		f()
	}
	if wizards.Load() != 0 || len(wizardsBy) != 0 {
		t.Fatalf("slots not freed: %d %v", wizards.Load(), wizardsBy)
	}
}

// A rejected wizard does not extend the connection, an admitted one does.
func TestWizardBusyNoExtend(t *testing.T) {
	db, _ := testutil.NewTestDB(t)
	d := &SSHD{DB: db, Host: "ssh.mailcover.test"}
	var mu sync.Mutex
	var longest time.Duration
	ext := func(x time.Duration) {
		mu.Lock()
		longest = max(longest, x)
		mu.Unlock()
	}
	run := func(key string) time.Duration {
		mu.Lock()
		longest = 0
		mu.Unlock()
		r, w := io.Pipe()
		reqs := make(chan *ssh.Request, 2)
		reqs <- &ssh.Request{Type: "pty-req"}
		reqs <- &ssh.Request{Type: "shell"}
		close(reqs)
		done := make(chan struct{})
		go func() { d.session(pipeChan{r, io.Discard}, reqs, []byte("k"), key, ext); close(done) }()
		time.Sleep(100 * time.Millisecond)
		w.Close()
		<-done
		mu.Lock()
		defer mu.Unlock()
		return longest
	}
	var free []func()
	for range wizardPerKey {
		free = append(free, wizardSlot("ip:full"))
	}
	if l := run("ip:full"); l != 0 {
		t.Fatalf("rejected, but still extended until %v", l)
	}
	for _, f := range free {
		f()
	}
	if l := run("ip:free"); l < wizardIdle {
		t.Fatalf("admitted, only extended until %v", l)
	}
}

// openWizard starts the wizard with a terminal over SSH.
func (f *flow) openWizard(dev testutil.Device) (*screen, io.Writer) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "any", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.Signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { c.Close() })
	s, _ := c.NewSession()
	scr := &screen{}
	s.Stdout = scr
	in, _ := s.StdinPipe()
	if err := s.RequestPty("xterm", 40, 120, ssh.TerminalModes{}); err != nil {
		f.t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		f.t.Fatal(err)
	}
	return scr, in
}

// A revoked device gets no new confirmation in a running wizard.
func TestWizardRevokedKeyNoNewVerify(t *testing.T) {
	f := newFlow(t)
	me, phone := testutil.NewDevice(), testutil.NewDevice()
	f.must(me, "redeem "+pay.SignAdminVoucher(f.adminKey, 3, time.Now().AddDate(0, 0, 1)))
	code := regexp.MustCompile(`link ([a-z2-7]{13})`).FindStringSubmatch(f.must(me, "link"))
	f.must(phone, "link "+code[1])

	scr, in := f.openWizard(phone)
	out := scr.expect(t, "Waiting for your email")
	m := reVerify.FindAllStringSubmatch(out, -1)
	if len(m) != 1 {
		t.Fatal(out)
	}
	n := ""
	for _, l := range strings.Split(f.must(me, "keys"), "\n") {
		if l != "" && !strings.Contains(l, "(this device)") {
			n = strings.Fields(l)[0]
		}
	}
	f.must(me, "revoke "+n)
	if c := f.mail("alice@example.com", m[0][1], testutil.SignedMail(t, "alice@example.com", m[0][1], "mailcover wrong")); c != 550 {
		t.Fatalf("wrong subject: %d", c)
	}
	scr.expect(t, "Try again?")
	io.WriteString(in, "\r")
	out = scr.expect(t, "Bye.")
	if m := reVerify.FindAllStringSubmatch(out, -1); len(m) != 1 {
		t.Fatalf("new token after revoke:\n%s", out)
	}
}

// Without a dedicated key the wizard shows how to make one and stops before selling anything.
func TestWizardKeyCheck(t *testing.T) {
	f := newFlow(t)
	dev := testutil.NewDevice()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "x", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.Signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, _ := c.NewSession()
	scr := &screen{}
	s.Stdout = scr
	in, _ := s.StdinPipe()
	if err := s.RequestPty("xterm", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	scr.expect(t, "Is this key only for mailcover?")
	io.WriteString(in, "\r")
	out := scr.expect(t, "Bye.")
	if !strings.Contains(out, "ssh-keygen -t ed25519 -f ~/.ssh/mailcover") || !strings.Contains(out, "IdentitiesOnly yes") ||
		strings.Contains(out, "Pick a package") {
		t.Fatalf("screen:\n%s", out)
	}
}
