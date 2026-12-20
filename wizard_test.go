package main

import (
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// screen sammelt, was der Assistent schreibt, ohne Farben.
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

// expect wartet, bis want auf dem Schirm steht, und liefert alles bis dahin.
func (s *screen) expect(t *testing.T, want string) string {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if out := s.text(); strings.Contains(out, want) {
			return out
		}
	}
	t.Fatalf("%q kam nicht, Schirm:\n%s", want, s.text())
	return ""
}

func TestWizard(t *testing.T) {
	wizardPayPoll = 50 * time.Millisecond
	f := newFlow(t)
	dev := newDevice()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "egal", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.signer)},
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

	// Kaufen: Auswahl, QR, warten, automatisch eingelöst
	scr.expect(t, "Pick a package")
	key("7\r") // ungültig, fragt nochmal
	key("1\r")
	out := scr.expect(t, "redeem it later with")
	v := regexp.MustCompile(`g20-[a-z2-7]{26}`).FindString(out)
	if v == "" || !strings.Contains(out, "0.015 XMR") || !strings.Contains(out, "█") {
		t.Fatal(out)
	}
	scr.expect(t, "Waiting for your payment")
	f.pay(v, 15_000_000_000, 999) // 1 Bestätigung
	scr.expect(t, "confirming 1/3")
	f.pay(v, 15_000_000_000, 980)
	scr.expect(t, "Paid. 20 credits")

	// Bestätigen: abgelehnte Mail, nochmal, dann richtig
	out = scr.expect(t, "Waiting for your email")
	m := reVerify.FindAllStringSubmatch(out, -1)
	if len(m) != 1 {
		t.Fatal(out)
	}
	if c := f.mail("alice@example.com", m[0][1], signedMail(t, "alice@example.com", m[0][1], "mailcover falsch")); c != 550 {
		t.Fatalf("falscher Betreff: %d", c)
	}
	scr.expect(t, "Try again?")
	key("\r")
	for len(m) < 2 {
		m = reVerify.FindAllStringSubmatch(scr.text(), -1)
		time.Sleep(20 * time.Millisecond)
	}
	if c := f.mail("alice@example.com", m[1][1], signedMail(t, "alice@example.com", m[1][1], m[1][2])); c != 250 {
		t.Fatalf("Bestätigung: %d", c)
	}
	scr.expect(t, "Address confirmed")

	// Erster Alias
	scr.expect(t, "which confirmed address?")
	key("alicx\x7f\x7fce@example.com\r") // mit Löschen
	out = scr.expect(t, "Save this alias")
	_, after, _ := strings.Cut(out, "Your new alias:")
	alias := regexp.MustCompile(`[a-z2-7]{26}@mailcover\.test`).FindString(after)
	if alias == "" {
		t.Fatal(out)
	}
	if code := f.mail("shop@shop.example", alias, "Subject: hi\n\nx\n"); code != 250 {
		t.Fatalf("an den Alias: %d", code)
	}

	// Menü, Status, Ende
	scr.expect(t, "Credits 19, addresses 1 of 3")
	key("4\r") // status
	scr.expect(t, "credits:   19")
	key("q\r")
	scr.expect(t, "Bye.")
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(scr.text(), "\n") && strings.Count(scr.text(), "\r\n") < strings.Count(scr.text(), "\n") {
		t.Fatal("Zeilenende ohne CR")
	}
}

// Ohne Terminal bleibt "ssh host" bei der Hilfe.
func TestShellWithoutPTY(t *testing.T) {
	f := newFlow(t)
	if out := f.must(newDevice(), ""); !strings.Contains(out, "buy 20|100") {
		t.Fatal(out)
	}
}

// pipeChan ist ein ssh.Channel aus einer Pipe: der Test schreibt in w, der Assistent liest.
type pipeChan struct {
	r *io.PipeReader
	io.Writer
}

func (p pipeChan) Read(b []byte) (int, error)                     { return p.r.Read(b) }
func (p pipeChan) Close() error                                   { return p.r.Close() }
func (p pipeChan) CloseWrite() error                              { return nil }
func (p pipeChan) SendRequest(string, bool, []byte) (bool, error) { return false, nil }
func (p pipeChan) Stderr() io.ReadWriter                          { return nil }

// Auch beim Warten auf die Zahlung endet der Assistent nach wizardTime, und die Verbindung wird
// darüber hinaus nicht verlängert. Vorher hielt ein Warten die Verbindung unbegrenzt offen.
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
		t.Fatalf("wait: %v nach %v", err, time.Since(start))
	}
	if _, err := tt.ask("> "); err != errAbort {
		t.Fatalf("ask nach Ablauf: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if longest > 300*time.Millisecond {
		t.Fatalf("Verbindung bis %v verlängert, über das Ende hinaus", longest)
	}
}

// Schickt der Client nach dem Ende weiter, hängt die Lese-Goroutine nicht fest.
func TestWizardReaderStops(t *testing.T) {
	r, w := io.Pipe()
	tt := newTTY(pipeChan{r, io.Discard}, func(time.Duration) {}, time.Now().Add(time.Hour))
	tt.close()
	go w.Write(make([]byte, 4096)) // mehr als der Puffer von t.in
	defer w.Close()
	// Die Goroutine gibt auf und schließt t.in: höchstens der Puffer kommt noch an, nicht alles
	n := 0
	for deadline := time.After(2 * time.Second); ; n++ {
		select {
		case _, ok := <-tt.in:
			if !ok {
				if n >= 4096 {
					t.Fatalf("nach dem Ende noch alles gelesen: %d", n)
				}
				return
			}
		case <-deadline:
			t.Fatal("Lese-Goroutine blockiert")
		}
	}
}

func TestWizardSlots(t *testing.T) {
	var free []func()
	for range wizardPerKey {
		f := wizardSlot("ip:a")
		if f == nil {
			t.Fatal("kein Platz")
		}
		free = append(free, f)
	}
	if wizardSlot("ip:a") != nil {
		t.Fatal("mehr als wizardPerKey je IP")
	}
	f := wizardSlot("ip:b")
	if f == nil {
		t.Fatal("andere IP abgewiesen")
	}
	f()
	for _, f := range free {
		f()
	}
	if wizards.Load() != 0 || len(wizardsBy) != 0 {
		t.Fatalf("Plätze nicht frei: %d %v", wizards.Load(), wizardsBy)
	}
}

// Ein abgewiesener Assistent verlängert die Verbindung nicht, ein zugelassener schon.
func TestWizardBusyNoExtend(t *testing.T) {
	db, _ := newTestDB(t)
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
		free = append(free, wizardSlot("ip:voll"))
	}
	if l := run("ip:voll"); l != 0 {
		t.Fatalf("abgewiesen, trotzdem bis %v verlängert", l)
	}
	for _, f := range free {
		f()
	}
	if l := run("ip:frei"); l < wizardIdle {
		t.Fatalf("zugelassen, nur bis %v verlängert", l)
	}
}

// openWizard startet den Assistenten mit Terminal über SSH.
func (f *flow) openWizard(dev device) (*screen, io.Writer) {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.sshAddr, &ssh.ClientConfig{
		User: "egal", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.signer)},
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

// Ein gesperrtes Gerät bekommt im laufenden Assistenten keine neue Bestätigung.
func TestWizardRevokedKeyNoNewVerify(t *testing.T) {
	f := newFlow(t)
	me, phone := newDevice(), newDevice()
	f.must(me, "redeem "+SignAdminVoucher(f.adminKey, 3, time.Now().AddDate(0, 0, 1)))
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
	if c := f.mail("alice@example.com", m[0][1], signedMail(t, "alice@example.com", m[0][1], "mailcover falsch")); c != 550 {
		t.Fatalf("falscher Betreff: %d", c)
	}
	scr.expect(t, "Try again?")
	io.WriteString(in, "\r")
	out = scr.expect(t, "Bye.")
	if m := reVerify.FindAllStringSubmatch(out, -1); len(m) != 1 {
		t.Fatalf("neues Token nach revoke:\n%s", out)
	}
}
