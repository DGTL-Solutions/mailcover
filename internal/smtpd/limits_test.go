package smtpd

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

// ipListener gives accepted connections a made-up sender IP, in the order announced with push.
// Without an announcement the real address stays.
type ipListener struct {
	net.Listener
	mu  sync.Mutex
	ips []string
}

func (l *ipListener) push(ip string) {
	l.mu.Lock()
	l.ips = append(l.ips, ip)
	l.mu.Unlock()
}

func (l *ipListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return c, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.ips) == 0 {
		return c, nil
	}
	ip := net.ParseIP(l.ips[0])
	l.ips = l.ips[1:]
	return &ipConn{Conn: c, addr: &net.TCPAddr{IP: ip, Port: c.RemoteAddr().(*net.TCPAddr).Port}}, nil
}

type ipConn struct {
	net.Conn
	addr net.Addr
}

func (c *ipConn) RemoteAddr() net.Addr { return c.addr }

func (r *rig) dialFrom(t *testing.T, ip string) *smtp.Client {
	t.Helper()
	r.l.push(ip)
	return testutil.DialTLS(t, r.addr)
}

// waitFree waits until all of the memory is free again.
func waitFree(t *testing.T, s *Server, within time.Duration) {
	t.Helper()
	end := time.Now().Add(within)
	for {
		s.mem.mu.Lock()
		free := s.mem.free
		s.mem.mu.Unlock()
		if free == s.Budget {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("memory not free after %v: %d of %d", within, free, s.Budget)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestIdleDataFromOneIPLeavesRoomForOthers(t *testing.T) {
	// MaxSize 1 MB, budget 6 MB: as in production (25 MB, 160 MB) a good 6 mails without SIZE fit
	r := setup(t, &testutil.FakeMX{}, func(s *Server) { s.Budget = 6 << 20 })
	for i := 0; i < 6; i++ {
		c := r.dialFrom(t, "192.0.2.1")
		t.Cleanup(func() { c.Close() })
		c.Mail("a@b.example")
		if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
			t.Fatal(err)
		}
		_, err := c.Data() // and then send nothing
		// Two hold a slot and memory, the rest wait
		if i < 2 && err != nil || i >= 2 && testutil.SMTPCode(err) != 451 {
			t.Fatalf("DATA %d from the same IP: %v", i+1, err)
		}
	}
	c := r.dialFrom(t, "198.51.100.7")
	c.Mail("shop@amazon.example")
	if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("other sender gets at DATA: %v", err)
	}
	io.WriteString(w, message)
	if err := w.Close(); err != nil {
		t.Fatalf("other sender: %v", err)
	}
}

func TestIdleDataIsDropped(t *testing.T) {
	r := setup(t, &testutil.FakeMX{}, func(s *Server) { s.dataGrace = 200 * time.Millisecond })
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	if _, err := c.Data(); err != nil {
		t.Fatal(err)
	}
	waitFree(t, r.srv, 3*time.Second)
	if _, err := c.Text.ReadLine(); err == nil {
		t.Fatal("connection still open")
	}
}

func TestSteadySlowDataStillWorks(t *testing.T) {
	r := setup(t, &testutil.FakeMX{}, func(s *Server) { s.dataGrace = 200 * time.Millisecond })
	c := testutil.DialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "Subject: slow\r\n\r\n")
	// net/smtp buffers 4 KB: 4 KB per step, so every step actually arrives
	chunk := strings.Repeat(strings.Repeat("x", 1022)+"\r\n", 4)
	for i := 0; i < 8; i++ { // past the grace period, above the minimum rate
		io.WriteString(w, chunk)
		time.Sleep(150 * time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("slow, steady sender: %v", err)
	}
}

func TestCappedAllocatesOnce(t *testing.T) {
	const need = 1 << 20
	c := &capped{max: need, b: []byte("X-Mailcover-Alias: a@mailcover.test\n")}
	chunk := bytes.Repeat([]byte("x"), 4096)
	c.Write(chunk)
	first := &c.b[0]
	for len(c.b)+len(chunk) <= need {
		c.Write(chunk)
	}
	if c.over || cap(c.b) > need || &c.b[0] != first {
		t.Fatalf("buffer reallocated or too big: cap %d, need %d, over %v", cap(c.b), need, c.over)
	}
	if !bytes.HasPrefix(c.b, []byte("X-Mailcover-Alias: a@mailcover.test\nxxx")) {
		t.Fatal("content changed")
	}
}

// readsClosed reads until the server closes and returns the duration. Fails if it is still open after within.
func readsClosed(t *testing.T, c net.Conn, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	c.SetReadDeadline(start.Add(within))
	_, err := io.Copy(io.Discard, c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("connection still open after %v", within)
	}
	return time.Since(start)
}

func TestIdleBeforeMailIsDropped(t *testing.T) {
	r := setup(t, &testutil.FakeMX{}, func(s *Server) { s.idleTimout = 200 * time.Millisecond })
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	readsClosed(t, c, 3*time.Second)
}

func TestSessionMustReachMail(t *testing.T) {
	r := setup(t, &testutil.FakeMX{}, func(s *Server) { s.mailTimout = 500 * time.Millisecond })
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { // NOOP does not keep the session open
		for i := 0; i < 30; i++ {
			if _, err := io.WriteString(c, "NOOP\r\n"); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	if d := readsClosed(t, c, 3*time.Second); d < 400*time.Millisecond {
		t.Fatalf("closed too early: %v", d)
	}
}

func TestSessionAfterMailMayPause(t *testing.T) {
	r := setup(t, &testutil.FakeMX{}, func(s *Server) {
		s.idleTimout, s.mailTimout = 300*time.Millisecond, 300*time.Millisecond
	})
	c := testutil.DialTLS(t, r.addr)
	if err := c.Mail("a@b.example"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // inside the transaction the normal timeout applies
	if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
		t.Fatalf("after pause: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, message)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// slowRelay delivers after delay and reports each start on started.
type slowRelay struct {
	delay   time.Duration
	started chan string
}

func (r *slowRelay) Deliver(ctx context.Context, target string, msg []byte) error {
	select {
	case r.started <- target:
	default:
	}
	select {
	case <-time.After(r.delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// send sends one mail to alias and returns the time from the end of the data to the reply.
func send(t *testing.T, c *smtp.Client, alias string) (time.Duration, error) {
	t.Helper()
	if err := c.Mail("shop@amazon.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt(alias + "@mailcover.test"); err != nil {
		return 0, err
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, message)
	start := time.Now()
	err = w.Close()
	return time.Since(start), err
}

// A sender who knows two aliases must not see from the reply time whether they share a target:
// while a mail to A is being delivered, B must answer just as fast, wherever B forwards to.
func TestDeliveryTimeHidesSharedTarget(t *testing.T) {
	const delay = 500 * time.Millisecond
	relay := &slowRelay{delay: delay, started: make(chan string, 1)}
	r := setup(t, &testutil.FakeMX{}, func(s *Server) { s.Relay = relay })
	same, err := r.srv.DB.AdminAlias(r.key, "secret@target.test", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.srv.DB.AdminAlias(r.key, "other@target.test", "")
	if err != nil {
		t.Fatal(err)
	}
	probe := func(b string) time.Duration {
		a := r.dialFrom(t, "192.0.2.1")
		defer a.Close()
		done := make(chan error, 1)
		go func() { _, err := send(t, a, r.alias); done <- err }()
		select { // A is being delivered
		case <-relay.started:
		case err := <-done:
			t.Fatalf("A before delivery: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("A not being delivered")
		}
		c := r.dialFrom(t, "198.51.100.7")
		defer c.Close()
		d, err := send(t, c, b)
		if err != nil {
			t.Fatalf("B: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("A: %v", err)
		}
		return d
	}
	dSame, dOther := probe(same), probe(other)
	t.Logf("reply for B while A is delivered: same target %v, other target %v", dSame, dOther)
	// Without a dependency both are delay plus a few ms. A fifth of the delivery time is far above the
	// noise and far below what waiting for A adds (almost a whole delivery).
	if diff := (dSame - dOther).Abs(); diff > delay/5 {
		t.Fatalf("same target %v, other target %v: difference %v reveals the shared target", dSame, dOther, diff)
	}
}

// Someone who knows several aliases of a target and fills them up to the limit must not see from RCPT
// to another alias whether it has the same target. Only the per-alias limit applies.
func TestRcptLimitHidesSharedTarget(t *testing.T) {
	r := setup(t, &testutil.FakeMX{}, func(s *Server) { s.Relay = &slowRelay{started: make(chan string, 1)} })
	aliases := []string{r.alias}
	for len(aliases) < 7 {
		a, err := r.srv.DB.AdminAlias(r.key, "secret@target.test", "")
		if err != nil {
			t.Fatal(err)
		}
		aliases = append(aliases, a)
	}
	// The hourly window must not roll over during the test
	if left := time.Until(time.Now().Truncate(time.Hour).Add(time.Hour)); left < 10*time.Second {
		time.Sleep(left + 100*time.Millisecond)
	}
	c := testutil.DialTLS(t, r.addr)
	defer c.Close()
	per := 50                       // default PerHour
	for _, a := range aliases[:6] { // 6 × 50 = 300 to the same target
		for i := 0; i < per; i++ {
			if _, err := send(t, c, a); err != nil {
				t.Fatalf("mail %d to %s: %v", i+1, a, err)
			}
		}
	}
	if err := c.Mail("shop@amazon.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt(aliases[0] + "@mailcover.test"); testutil.SMTPCode(err) != 451 {
		t.Fatalf("per-alias limit: %v, want 451", err)
	}
	if err := c.Rcpt(aliases[6] + "@mailcover.test"); err != nil {
		t.Fatalf("unused alias with the same target: %v", err)
	}
}
