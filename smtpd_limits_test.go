package main

import (
	"bytes"
	"io"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"
)

// ipListener gibt angenommenen Verbindungen eine ausgedachte Absender-IP, der Reihe nach wie mit push
// angekündigt. Ohne Ankündigung bleibt die echte Adresse.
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
	return dialTLS(t, r.addr)
}

// waitFree wartet, bis der ganze Speicher wieder frei ist.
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
			t.Fatalf("Speicher nach %v nicht frei: %d von %d", within, free, s.Budget)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestIdleDataFromOneIPLeavesRoomForOthers(t *testing.T) {
	// MaxSize 1 MB, Budget 6 MB: wie im Betrieb (25 MB, 160 MB) reichen gut 6 Mails ohne SIZE
	r := setup(t, &fakeMX{}, func(s *Server) { s.Budget = 6 << 20 })
	for i := 0; i < 6; i++ {
		c := r.dialFrom(t, "192.0.2.1")
		t.Cleanup(func() { c.Close() })
		c.Mail("a@b.example")
		if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
			t.Fatal(err)
		}
		_, err := c.Data() // und dann nichts senden
		// Zwei halten Platz und Speicher, die übrigen warten
		if i < 2 && err != nil || i >= 2 && code(err) != 451 {
			t.Fatalf("DATA %d von derselben IP: %v", i+1, err)
		}
	}
	c := r.dialFrom(t, "198.51.100.7")
	c.Mail("shop@amazon.example")
	if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("anderer Absender bekommt bei DATA: %v", err)
	}
	io.WriteString(w, message)
	if err := w.Close(); err != nil {
		t.Fatalf("anderer Absender: %v", err)
	}
}

func TestIdleDataIsDropped(t *testing.T) {
	r := setup(t, &fakeMX{}, func(s *Server) { s.dataGrace = 200 * time.Millisecond })
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	if _, err := c.Data(); err != nil {
		t.Fatal(err)
	}
	waitFree(t, r.srv, 3*time.Second)
	if _, err := c.Text.ReadLine(); err == nil {
		t.Fatal("Verbindung noch offen")
	}
}

func TestSteadySlowDataStillWorks(t *testing.T) {
	r := setup(t, &fakeMX{}, func(s *Server) { s.dataGrace = 200 * time.Millisecond })
	c := dialTLS(t, r.addr)
	c.Mail("a@b.example")
	c.Rcpt(r.alias + "@mailcover.test")
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "Subject: langsam\r\n\r\n")
	// net/smtp puffert 4 KB: je Schritt 4 KB, damit jeder Schritt auch ankommt
	chunk := strings.Repeat(strings.Repeat("x", 1022)+"\r\n", 4)
	for i := 0; i < 8; i++ { // über die Schonfrist hinaus, über der Mindestrate
		io.WriteString(w, chunk)
		time.Sleep(150 * time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("langsamer, stetiger Absender: %v", err)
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
		t.Fatalf("Puffer neu angelegt oder zu groß: cap %d, need %d, over %v", cap(c.b), need, c.over)
	}
	if !bytes.HasPrefix(c.b, []byte("X-Mailcover-Alias: a@mailcover.test\nxxx")) {
		t.Fatal("Inhalt verändert")
	}
}

// readsClosed liest, bis der Server schließt, und liefert die Dauer. Fehler, wenn er nach within noch offen ist.
func readsClosed(t *testing.T, c net.Conn, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	c.SetReadDeadline(start.Add(within))
	_, err := io.Copy(io.Discard, c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("Verbindung nach %v noch offen", within)
	}
	return time.Since(start)
}

func TestIdleBeforeMailIsDropped(t *testing.T) {
	r := setup(t, &fakeMX{}, func(s *Server) { s.idleTimout = 200 * time.Millisecond })
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	readsClosed(t, c, 3*time.Second)
}

func TestSessionMustReachMail(t *testing.T) {
	r := setup(t, &fakeMX{}, func(s *Server) { s.mailTimout = 500 * time.Millisecond })
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { // NOOP hält die Sitzung nicht offen
		for i := 0; i < 30; i++ {
			if _, err := io.WriteString(c, "NOOP\r\n"); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	if d := readsClosed(t, c, 3*time.Second); d < 400*time.Millisecond {
		t.Fatalf("zu früh geschlossen: %v", d)
	}
}

func TestSessionAfterMailMayPause(t *testing.T) {
	r := setup(t, &fakeMX{}, func(s *Server) {
		s.idleTimout, s.mailTimout = 300*time.Millisecond, 300*time.Millisecond
	})
	c := dialTLS(t, r.addr)
	if err := c.Mail("a@b.example"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // in der Transaktion gilt die normale Frist
	if err := c.Rcpt(r.alias + "@mailcover.test"); err != nil {
		t.Fatalf("nach Pause: %v", err)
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
