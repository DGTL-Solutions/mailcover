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
