package main

// Eingehender SMTP-Dienst. Hält jede Mail nur im RAM, leitet sie noch während der Verbindung
// weiter und antwortet dem Absender erst danach. Schreibt nichts auf Platte, loggt nichts.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Server struct {
	Hostname string
	Domain   string
	MaxSize  int64
	MaxConns int
	MaxPerIP int
	Inflight int // gleichzeitige Weiterleitungen (RAM-Bedarf: Inflight × MaxSize)
	PerHour  int // Mails pro Alias und Stunde, darüber 451 (Zähler nur im RAM)
	TLS      *tls.Config
	Relay    interface {
		Deliver(context.Context, string, []byte) error
	}
	table     atomic.Pointer[Table]
	conns     chan struct{}
	inflight  chan struct{}
	mu        sync.Mutex
	perIP     map[string]int
	hour      int64
	perAlias  map[[32]byte]int
	cmdTimout time.Duration
}

func (s *Server) init() {
	if s.MaxConns == 0 {
		s.MaxConns = 200
	}
	if s.MaxPerIP == 0 {
		s.MaxPerIP = 10
	}
	if s.Inflight == 0 {
		s.Inflight = 4
	}
	if s.MaxSize == 0 {
		s.MaxSize = 25 << 20
	}
	if s.PerHour == 0 {
		s.PerHour = 50
	}
	if s.cmdTimout == 0 {
		s.cmdTimout = 5 * time.Minute
	}
	s.conns = make(chan struct{}, s.MaxConns)
	s.inflight = make(chan struct{}, s.Inflight)
	s.perIP = map[string]int{}
	s.perAlias = map[[32]byte]int{}
}

// allow zählt eine Mail für den Alias. Der Zähler steht nur im RAM, unter einem Hash statt dem Alias,
// und wird jede volle Stunde komplett verworfen.
func (s *Server) allow(alias string) bool {
	h := time.Now().Unix() / 3600
	k := sha256.Sum256([]byte(alias))
	s.mu.Lock()
	defer s.mu.Unlock()
	if h != s.hour {
		s.hour, s.perAlias = h, map[[32]byte]int{}
	}
	if s.perAlias[k] >= s.PerHour {
		return false
	}
	s.perAlias[k]++
	return true
}

func (s *Server) SetTable(t *Table) { s.table.Store(t) }

// WatchTable lädt die Tabelle neu, sobald die CLI sie ersetzt hat.
func (s *Server) WatchTable(ctx context.Context, dir string) {
	var lastMod time.Time
	var lastSize int64
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if st, err := os.Stat(filepath.Join(dir, dataFile)); err == nil && (!st.ModTime().Equal(lastMod) || st.Size() != lastSize) {
			if t, err := loadTable(dir); err == nil {
				s.SetTable(t)
				lastMod, lastSize = st.ModTime(), st.Size()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) Serve(l net.Listener) error {
	s.init()
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go s.accept(c)
	}
}

func (s *Server) accept(c net.Conn) {
	defer c.Close()
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	select {
	case s.conns <- struct{}{}:
		defer func() { <-s.conns }()
	default:
		fmt.Fprintf(c, "421 4.3.2 %s busy\r\n", s.Hostname)
		return
	}
	s.mu.Lock()
	if s.perIP[ip] >= s.MaxPerIP {
		s.mu.Unlock()
		fmt.Fprintf(c, "421 4.7.0 %s too many connections\r\n", s.Hostname)
		return
	}
	s.perIP[ip]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.perIP[ip]--; s.perIP[ip] <= 0 {
			delete(s.perIP, ip)
		}
		s.mu.Unlock()
	}()
	c.SetDeadline(time.Now().Add(30 * time.Minute)) // harte Obergrenze pro Sitzung
	(&session{s: s, conn: c}).run()
}

type session struct {
	s        *Server
	conn     net.Conn
	br       *bufio.Reader
	bw       *bufio.Writer
	tls      bool
	helo     bool
	mail     bool
	rcpt     string
	target   string // leer = Bounce-Senke
	hasRcpt  bool
	errCount int
}

func (ss *session) reply(code int, text string) {
	fmt.Fprintf(ss.bw, "%d %s\r\n", code, text)
	ss.bw.Flush()
}

func (ss *session) reset() {
	ss.mail, ss.hasRcpt, ss.rcpt, ss.target = false, false, "", ""
}

func (ss *session) setConn(c net.Conn) {
	ss.conn = c
	ss.br = bufio.NewReaderSize(c, 4096)
	ss.bw = bufio.NewWriter(c)
}

// readLine liest höchstens 4 KB pro Zeile, längere Zeilen beenden die Sitzung.
func (ss *session) readLine() (string, error) {
	ss.conn.SetReadDeadline(time.Now().Add(ss.s.cmdTimout))
	line, err := ss.br.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

func (ss *session) run() {
	ss.setConn(ss.conn)
	ss.reply(220, ss.s.Hostname+" ESMTP")
	for {
		line, err := ss.readLine()
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				ss.reply(500, "5.5.2 Line too long")
			}
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		switch verb {
		case "EHLO", "HELO":
			ss.reset()
			ss.helo = true
			if verb == "HELO" {
				ss.reply(250, ss.s.Hostname)
				continue
			}
			ext := []string{ss.s.Hostname, "SIZE " + strconv.FormatInt(ss.s.MaxSize, 10), "8BITMIME", "ENHANCEDSTATUSCODES"}
			if !ss.tls && ss.s.TLS != nil {
				ext = append(ext, "STARTTLS")
			}
			for i, e := range ext {
				sep := "-"
				if i == len(ext)-1 {
					sep = " "
				}
				fmt.Fprintf(ss.bw, "250%s%s\r\n", sep, e)
			}
			ss.bw.Flush()
		case "STARTTLS":
			if ss.tls || ss.s.TLS == nil {
				ss.reply(503, "5.5.1 TLS already active")
				continue
			}
			ss.reply(220, "2.0.0 Ready to start TLS")
			tc := tls.Server(ss.conn, ss.s.TLS)
			tc.SetDeadline(time.Now().Add(time.Minute))
			if err := tc.Handshake(); err != nil {
				return
			}
			tc.SetDeadline(time.Now().Add(30 * time.Minute))
			ss.setConn(tc)
			ss.tls, ss.helo = true, false
			ss.reset()
		case "MAIL":
			switch {
			case !ss.tls:
				// Ohne TLS nimmt mailcover nichts an. So läuft nie etwas im Klartext.
				ss.reply(530, "5.7.0 Must issue a STARTTLS command first")
			case !ss.helo:
				ss.reply(503, "5.5.1 EHLO first")
			case ss.mail:
				ss.reply(503, "5.5.1 Nested MAIL command")
			default:
				addr, params, ok := parsePath(arg, "FROM:")
				if !ok {
					ss.reply(501, "5.5.4 Syntax error in MAIL")
					continue
				}
				_ = addr // Der Absender wird nicht gebraucht und nirgends gespeichert
				if sz := paramValue(params, "SIZE"); sz != "" {
					if n, err := strconv.ParseInt(sz, 10, 64); err == nil && n > ss.s.MaxSize {
						ss.reply(552, "5.3.4 Message too big")
						continue
					}
				}
				ss.mail = true
				ss.reply(250, "2.1.0 OK")
			}
		case "RCPT":
			if !ss.mail {
				ss.reply(503, "5.5.1 MAIL first")
				continue
			}
			if ss.hasRcpt {
				// Ein Empfänger pro Zustellung, damit jedes Ergebnis eindeutig zurückgeht
				ss.reply(452, "4.5.3 Too many recipients")
				continue
			}
			addr, _, ok := parsePath(arg, "TO:")
			if !ok {
				ss.reply(501, "5.5.4 Syntax error in RCPT")
				continue
			}
			code, text, target, ok := ss.s.route(addr)
			if !ok {
				ss.errCount++
				if ss.errCount > 10 {
					ss.reply(421, "4.7.0 Too many errors")
					return
				}
				ss.reply(code, text)
				continue
			}
			ss.hasRcpt, ss.rcpt, ss.target = true, addr, target
			ss.reply(250, "2.1.5 OK")
		case "DATA":
			if !ss.hasRcpt {
				ss.reply(503, "5.5.1 RCPT first")
				continue
			}
			ss.reply(354, "End data with <CR><LF>.<CR><LF>")
			ss.conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
			buf := &capped{max: ss.s.MaxSize}
			if a, ok := normalizeAlias(ss.rcpt); ok && ss.target != "" {
				// Die einzige Änderung an der Mail: oben eine Kopfzeile mit dem Alias, damit der Empfänger
				// immer sieht, worüber sie kam (auch bei BCC und Listen). Neue Kopfzeilen sind nicht
				// DKIM-signiert, die Signatur des Absenders bleibt gültig.
				buf.b = []byte("X-Mailcover-Alias: " + a + "@" + ss.s.Domain + "\n")
			}
			if _, err := io.Copy(buf, textproto.NewReader(ss.br).DotReader()); err != nil {
				return
			}
			code, text := ss.s.deliver(ss.target, buf)
			clear(buf.b)
			ss.reset()
			ss.reply(code, text)
		case "RSET":
			ss.reset()
			ss.reply(250, "2.0.0 OK")
		case "NOOP":
			ss.reply(250, "2.0.0 OK")
		case "VRFY":
			ss.reply(252, "2.5.0 Cannot verify")
		case "QUIT":
			ss.reply(221, "2.0.0 Bye")
			return
		default:
			ss.errCount++
			if ss.errCount > 10 {
				ss.reply(421, "4.7.0 Too many errors")
				return
			}
			ss.reply(502, "5.5.2 Command not recognized")
		}
	}
}

// route prüft den Empfänger. Unbekannt, gesperrt und „nie existiert“ sehen gleich aus.
func (s *Server) route(addr string) (code int, text, target string, ok bool) {
	at := strings.LastIndexByte(addr, '@')
	if at < 1 || !strings.EqualFold(addr[at+1:], s.Domain) {
		return 550, "5.7.1 Relaying denied", "", false
	}
	local := strings.ToLower(addr[:at])
	// Bounces an unsere Envelope-Absender und postmaster@ werden angenommen und verworfen
	if strings.HasPrefix(local, "b-") || local == "postmaster" || local == "abuse" {
		return 0, "", "", true
	}
	t := s.table.Load()
	if t == nil {
		return 451, "4.3.0 Try again later", "", false
	}
	a, valid := normalizeAlias(local)
	if !valid {
		return 550, "5.1.1 User unknown", "", false
	}
	target, found := t.Lookup(a)
	if !found {
		return 550, "5.1.1 User unknown", "", false
	}
	if !s.allow(a) {
		return 451, "4.7.0 Too many messages for this address, try again later", "", false
	}
	return 0, "", target, true
}

func (s *Server) deliver(target string, buf *capped) (int, string) {
	if buf.over {
		return 552, "5.3.4 Message too big"
	}
	if target == "" {
		return 250, "2.0.0 OK" // Bounce-Senke: annehmen und vergessen
	}
	select {
	case s.inflight <- struct{}{}:
		defer func() { <-s.inflight }()
	case <-time.After(2 * time.Minute):
		return 451, "4.3.2 Try again later"
	}
	err := s.Relay.Deliver(context.Background(), target, buf.b)
	if err == nil {
		return 250, "2.0.0 OK"
	}
	var de *DeliveryError
	if errors.As(err, &de) && de.Permanent {
		return 550, "5.7.1 Delivery failed"
	}
	return 451, "4.4.1 Try again later"
}

// capped sammelt die Mail bis zur Größengrenze und verwirft den Rest (das Protokoll muss weiterlaufen).
type capped struct {
	b    []byte
	max  int64
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if !c.over {
		if int64(len(c.b)+len(p)) > c.max {
			c.over = true
			clear(c.b)
			c.b = nil
		} else {
			c.b = append(c.b, p...)
		}
	}
	return len(p), nil
}

func parsePath(arg, prefix string) (addr, params string, ok bool) {
	arg = strings.TrimSpace(arg)
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return "", "", false
	}
	rest := strings.TrimSpace(arg[len(prefix):])
	if strings.HasPrefix(rest, "<") {
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return "", "", false
		}
		addr, params = rest[1:end], strings.TrimSpace(rest[end+1:])
	} else {
		addr, params, _ = strings.Cut(rest, " ")
	}
	if strings.ContainsAny(addr, " \t\r\n") {
		return "", "", false
	}
	// Source-Routes (@a,@b:user@x) abschneiden
	if i := strings.IndexByte(addr, ':'); i >= 0 && strings.HasPrefix(addr, "@") {
		addr = addr[i+1:]
	}
	return addr, params, true
}

func paramValue(params, key string) string {
	for _, p := range strings.Fields(params) {
		k, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}
