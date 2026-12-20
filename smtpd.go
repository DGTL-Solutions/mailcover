package main

// Eingehender SMTP-Dienst. Hält jede Mail nur im RAM, leitet sie noch während der Verbindung
// weiter und antwortet dem Absender erst danach. Schreibt nichts auf Platte, loggt nichts.

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Server struct {
	Hostname  string
	Domain    string
	MaxSize   int64
	MaxConns  int
	MaxPerIP  int
	Inflight  int    // gleichzeitige Zustellungen gesamt
	Budget    int64  // Speicher für Mails in Zustellung, Plätze nach Größe
	PerHour   int    // zugestellte Mails pro Alias und Stunde
	PerTarget int    // zugestellte Mails pro Zieladresse und Stunde
	Admin     string // Ziel für abuse@ und postmaster@, leer = verwerfen
	TLS       *tls.Config
	DB        *DB
	Codes     *Codes
	TXT       TXTLookup
	Boxes     *Boxes // Pull-Postfächer, nil = Pull aus
	PullPerIP int64  // Pull-Bytes je Absender-IP und Stunde, 0 = pullPerIP
	Relay     interface {
		Deliver(context.Context, string, []byte) error
	}
	conns      chan struct{}
	inflight   chan struct{}
	mem        budget
	busy       busySet // je Zieladresse höchstens eine Zustellung
	mu         sync.Mutex
	perIP      map[string]int
	hourly     *window
	pullBytes  *window       // Pull-Bytes je Absender-IP und Stunde
	cmdTimout  time.Duration // Frist je Befehl in einer Transaktion
	idleTimout time.Duration // Frist je Befehl außerhalb einer Transaktion
	mailTimout time.Duration // bis zum ersten MAIL, danach gilt die volle Sitzungsdauer
	dataGrace  time.Duration // danach muss DATA mit minDataRate ankommen
}

const (
	dataPerIP   = 2    // gleichzeitige Mails im Empfang je Absender (IPv6 je /64), die Platz und Speicher halten
	minDataRate = 1024 // Byte pro Sekunde, die ein Absender in DATA nach dataGrace mindestens schickt
)

func (s *Server) init() {
	if s.MaxConns == 0 {
		s.MaxConns = 200
	}
	if s.MaxPerIP == 0 {
		s.MaxPerIP = 10
	}
	if s.Inflight == 0 {
		s.Inflight = 16
	}
	if s.Budget == 0 {
		// MemoryMax 512 MiB: Mails 160, dazu 2 Pull-Abrufe (je bis 25 MB), 2 Argon2 (je 64 MiB), Rest Laufzeit
		s.Budget = 160 << 20
	}
	if s.PerTarget == 0 {
		s.PerTarget = 300
	}
	if s.TXT == nil {
		s.TXT = net.DefaultResolver.LookupTXT
	}
	if s.MaxSize == 0 {
		s.MaxSize = 25 << 20
	}
	if s.PerHour == 0 {
		s.PerHour = 50
	}
	if s.PullPerIP == 0 {
		s.PullPerIP = pullPerIP
	}
	if s.cmdTimout == 0 {
		s.cmdTimout = 5 * time.Minute
	}
	if s.idleTimout == 0 {
		s.idleTimout = time.Minute
	}
	if s.mailTimout == 0 {
		s.mailTimout = 2 * time.Minute
	}
	if s.dataGrace == 0 {
		s.dataGrace = 30 * time.Second
	}
	s.conns = make(chan struct{}, s.MaxConns)
	s.inflight = make(chan struct{}, s.Inflight)
	s.perIP = map[string]int{}
	s.hourly = newWindow(time.Hour)
	s.pullBytes = newWindow(time.Hour)
	s.mem.free = s.Budget
}

// WatchDB lädt neu, sobald die CLI die Datei geändert hat.
func (s *Server) WatchDB(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.DB.Refresh()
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
	if !s.hold(ip, s.MaxPerIP) {
		fmt.Fprintf(c, "421 4.7.0 %s too many connections\r\n", s.Hostname)
		return
	}
	defer s.release(ip)
	now := time.Now()
	// Bis zum ersten MAIL (das TLS verlangt) nur kurz, danach die harte Obergrenze pro Sitzung
	end := now.Add(s.mailTimout)
	c.SetWriteDeadline(end)
	(&session{s: s, conn: c, end: end, full: now.Add(30 * time.Minute), ip: ipKey(c.RemoteAddr())}).run()
}

// hold zählt eine Belegung je Schlüssel, höchstens max gleichzeitig.
func (s *Server) hold(key string, max int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP[key] >= max {
		return false
	}
	s.perIP[key]++
	return true
}

func (s *Server) release(key string) {
	s.mu.Lock()
	if s.perIP[key]--; s.perIP[key] <= 0 {
		delete(s.perIP, key)
	}
	s.mu.Unlock()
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
	kind     int    // was mit der Mail passiert, siehe route
	target   string // Ziel bei kindForward
	sender   bool   // Umschlag-Absender nicht leer
	size     int64  // angekündigte Größe (SIZE), 0 = unbekannt
	hasRcpt  bool
	errCount int
	end      time.Time // Ende der Sitzung, gilt für jede Lese-Frist
	full     time.Time // Ende der Sitzung ab dem ersten MAIL
	ip       string    // Absender, IPv6 je /64
	err      error     // Schreibfehler: Sitzung beenden
}

func (ss *session) reply(code int, text string) {
	fmt.Fprintf(ss.bw, "%d %s\r\n", code, text)
	if err := ss.bw.Flush(); err != nil {
		ss.err = err
	}
}

// readDeadline setzt eine Lese-Frist, höchstens bis zum Ende der Sitzung.
func (ss *session) readDeadline(d time.Duration) {
	t := time.Now().Add(d)
	if t.After(ss.end) {
		t = ss.end
	}
	ss.conn.SetReadDeadline(t)
}

func (ss *session) reset() {
	ss.mail, ss.hasRcpt, ss.rcpt, ss.target, ss.kind, ss.sender, ss.size = false, false, "", "", 0, false, 0
}

func (ss *session) setConn(c net.Conn) {
	ss.conn = c
	ss.br = bufio.NewReaderSize(c, 4096)
	ss.bw = bufio.NewWriter(c)
}

// readLine liest höchstens 4 KB pro Zeile, längere Zeilen beenden die Sitzung.
func (ss *session) readLine() (string, error) {
	if ss.mail {
		ss.readDeadline(ss.s.cmdTimout)
	} else {
		ss.readDeadline(ss.s.idleTimout)
	}
	line, err := ss.br.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

func (ss *session) run() {
	ss.setConn(ss.conn)
	ss.reply(220, ss.s.Hostname+" ESMTP")
	for ss.err == nil {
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
			if ss.br.Buffered() > 0 {
				return // Klartext nach STARTTLS darf nie in die TLS-Sitzung rutschen
			}
			ss.reply(220, "2.0.0 Ready to start TLS")
			tc := tls.Server(ss.conn, ss.s.TLS)
			tc.SetDeadline(time.Now().Add(time.Minute))
			if err := tc.Handshake(); err != nil {
				return
			}
			tc.SetReadDeadline(time.Time{})
			tc.SetWriteDeadline(ss.end)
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
				// Vom Absender bleibt nur, ob er leer ist (Bounces dürfen nichts bestätigen)
				ss.sender = addr != ""
				if sz := paramValue(params, "SIZE"); sz != "" {
					n, err := strconv.ParseInt(sz, 10, 64)
					if err == nil && n > ss.s.MaxSize {
						ss.reply(552, "5.3.4 Message too big")
						continue
					}
					if err == nil && n > 0 {
						ss.size = n
					}
				}
				ss.mail = true
				if ss.end.Before(ss.full) {
					ss.end = ss.full
					ss.conn.SetWriteDeadline(ss.end)
				}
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
			code, text, kind, target, canon, ok := ss.s.route(addr)
			if !ok {
				ss.errCount++
				if ss.errCount > 10 {
					ss.reply(421, "4.7.0 Too many errors")
					return
				}
				ss.reply(code, text)
				continue
			}
			ss.hasRcpt, ss.rcpt, ss.kind, ss.target = true, canon, kind, target
			ss.reply(250, "2.1.5 OK")
		case "DATA":
			if !ss.hasRcpt {
				ss.reply(503, "5.5.1 RCPT first")
				continue
			}
			ss.data()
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

// data nimmt eine Mail an. Weiterleitungen brauchen einen freien Zustellplatz und Speicher nach Größe;
// Bestätigungs- und Stopp-Mails sind klein. Die Bounce-Senke liest ins Leere.
func (ss *session) data() {
	defer ss.reset()
	s := ss.s
	var w io.Writer = io.Discard
	var buf *capped
	switch ss.kind {
	case kindForward, kindAdmin:
		need := s.MaxSize
		if ss.size > 0 {
			need = ss.size + 64<<10
		}
		if strings.HasPrefix(ss.target, pullPrefix) {
			need *= 2 // Klartext und Chiffretext liegen kurz gleichzeitig im Speicher
		}
		// Ein Absender allein kann nicht alle Plätze und den ganzen Speicher halten
		key := "d:" + ss.ip
		if !s.hold(key, dataPerIP) {
			ss.reply(451, "4.3.2 Try again later")
			return
		}
		defer s.release(key)
		select {
		case s.inflight <- struct{}{}:
			defer func() { <-s.inflight }()
		default:
			ss.reply(451, "4.3.2 Try again later")
			return
		}
		if !s.mem.take(need) {
			ss.reply(451, "4.3.2 Try again later")
			return
		}
		defer s.mem.give(need)
		// Die einzigen Änderungen an der Mail: oben Kopfzeilen mit dem Alias und der Stopp-Adresse, damit der Empfänger
		// immer sieht, worüber sie kam (auch bei BCC und Listen). Neue Kopfzeilen sind nicht
		// DKIM-signiert, die Signatur des Absenders bleibt gültig.
		// Dazu, wie der Empfänger den Alias abstellt, auch wenn er kein Konto hat.
		head := "X-Mailcover-Alias: " + ss.rcpt + "\n"
		if ss.kind == kindForward {
			local := ss.rcpt[:strings.IndexByte(ss.rcpt, '@')]
			head += "X-Mailcover-Stop: <mailto:stop-" + ss.rcpt + "?subject=mailcover%20stop%20" + local + ">\n"
		}
		buf = &capped{max: need, b: []byte(head)}
	case kindVerify, kindStop:
		buf = &capped{max: 64 << 10}
	}
	if buf != nil {
		w = buf
		defer func() { clear(buf.b) }()
	}
	hdr := 0
	if buf != nil {
		hdr = len(buf.b)
	}
	ss.reply(354, "End data with <CR><LF>.<CR><LF>")
	now := time.Now()
	end := now.Add(10 * time.Minute)
	if end.After(ss.end) {
		end = ss.end
	}
	bare, err := readData(&pacedData{br: ss.br, conn: ss.conn, start: now.Add(s.dataGrace), end: end}, w)
	switch {
	case err != nil:
		ss.err = err
	case bare:
		// Nackte CR oder LF erlauben SMTP-Smuggling (RFC 5321 2.3.8), wie Postfix ablehnen
		ss.reply(550, "5.6.0 Bare CR or LF not allowed")
	case buf == nil:
		ss.reply(250, "2.0.0 OK") // Bounce-Senke: annehmen und vergessen
	case buf.over:
		ss.reply(552, "5.3.4 Message too big")
	case ss.kind == kindVerify || ss.kind == kindStop:
		ss.reply(ss.s.confirm(ss.kind, ss.rcpt, ss.sender, buf.b))
	case len(buf.b) > hdr && (buf.b[hdr] == ' ' || buf.b[hdr] == '\t'):
		ss.reply(550, "5.6.0 Malformed header") // würde in unsere Kopfzeile hineinfalten
	default:
		var code int
		var text string
		// Je Ziel eine Zustellung zugleich. Erst nach DATA und mit Warten, damit niemand an einer
		// schnellen Ablehnung erkennt, dass gerade etwas an dasselbe Ziel geht.
		if !s.busy.wait(ss.target, 2*time.Minute) {
			ss.reply(451, "4.3.2 Try again later")
			return
		}
		defer s.busy.release(ss.target)
		if isPull(ss.target) {
			code, text = s.store(ss.ip, ss.target, buf.b)
		} else {
			code, text = s.deliver(ss.target, buf.b)
		}
		if code == 250 {
			key := "a:" + ss.rcpt
			if ss.kind == kindAdmin {
				key = "a:admin"
			}
			s.hourly.add(key, 1)
			s.hourly.add("t:"+ss.target, 1)
		}
		ss.reply(code, text)
	}
}

// confirm prüft eine Bestätigungs- oder Stopp-Mail per DKIM. Das Token gilt nur für einen Versuch.
func (s *Server) confirm(kind int, rcpt string, sender bool, msg []byte) (int, string) {
	local := strings.ToLower(rcpt[:strings.LastIndexByte(rcpt, '@')])
	to := local + "@" + s.Domain
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch kind {
	case kindVerify:
		token := strings.TrimPrefix(local, "v-")
		p, ok := s.Codes.PeekVerify(token)
		if !ok || !sender {
			s.Codes.TakeVerify(token)
			return 550, "5.7.1 Not confirmed"
		}
		from, err := checkSignedMail(ctx, msg, to, "mailcover "+p.code, time.Now(), s.TXT)
		if errors.Is(err, errDKIMTemp) {
			// Nur DNS war gerade nicht da: Token bleibt, der Absender stellt später erneut zu
			return 451, "4.4.3 Try again later"
		}
		// Sonst gilt das Token für genau einen Versuch
		if _, ok := s.Codes.TakeVerify(token); !ok || err != nil || s.DB.AddAddress(p.acct, from) != nil {
			return 550, "5.7.1 Not confirmed"
		}
		return 250, "2.0.0 Confirmed"
	default:
		if !sender {
			return 550, "5.7.1 Not confirmed"
		}
		// Der Betreff nennt den Alias und ist signiert: Eine Stopp-Mail gilt so nur für diesen einen Alias
		alias := strings.TrimPrefix(local, "stop-")
		from, err := checkSignedMail(ctx, msg, to, "mailcover stop "+alias, time.Now(), s.TXT)
		if errors.Is(err, errDKIMTemp) {
			return 451, "4.4.3 Try again later"
		}
		if err != nil || s.DB.DropAlias(alias, from) != nil {
			return 550, "5.7.1 Not confirmed"
		}
		return 250, "2.0.0 Alias deleted"
	}
}

// readData liest den DATA-Teil bis zur Zeile ".", streng nach RFC 5321: Zeilenende nur CRLF.
// Die Mail geht mit LF-Zeilenenden und ohne Punkt-Maskierung an w. bare meldet nackte CR oder LF;
// die Mail wird dann zu Ende gelesen, damit das Protokoll synchron bleibt, aber nicht zugestellt.
func readData(r io.ByteReader, w io.Writer) (bare bool, err error) {
	out := make([]byte, 0, 4096)
	bol, dot, cr := true, false, false // Zeilenanfang, Zeile bisher nur ".", CR gesehen
	for {
		c, err := r.ReadByte()
		if err != nil {
			return bare, err
		}
		if cr {
			cr = false
			if c == '\n' {
				if dot {
					_, err := w.Write(out)
					return bare, err
				}
				out = append(out, '\n')
				bol = true
				continue
			}
			bare = true
		}
		switch {
		case c == '\r':
			cr = true
			continue
		case c == '\n':
			bare, bol, dot = true, false, false
			continue
		case bol && c == '.':
			bol, dot = false, true // Punkt-Maskierung entfernen
			continue
		}
		bol, dot = false, false
		out = append(out, c)
		if len(out) == cap(out) {
			if _, err := w.Write(out); err != nil {
				return bare, err
			}
			out = out[:0]
		}
	}
}

// pacedData bricht DATA ab, wenn nach der Schonfrist weniger als minDataRate ankommt.
// So hält niemand Platz und Speicher, ohne die Mail auch zu schicken.
type pacedData struct {
	br    *bufio.Reader
	conn  net.Conn
	start time.Time // Ende der Schonfrist
	end   time.Time // späteste Frist
	n     int64
}

func (p *pacedData) ReadByte() (byte, error) {
	if p.br.Buffered() == 0 {
		dl := p.start.Add(time.Duration(p.n) * time.Second / minDataRate)
		if dl.After(p.end) {
			dl = p.end
		}
		p.conn.SetReadDeadline(dl)
	}
	p.n++
	return p.br.ReadByte()
}

const (
	kindSink = iota
	kindForward
	kindAdmin
	kindVerify
	kindStop
)

// route prüft den Empfänger. Unbekannt, gesperrt und „nie existiert“ sehen gleich aus.
// canon ist der Empfänger in fester Schreibweise; nach ihr wird gezählt und sie steht in der Kopfzeile.
func (s *Server) route(addr string) (code int, text string, kind int, target, canon string, ok bool) {
	at := strings.LastIndexByte(addr, '@')
	if at < 1 || !strings.EqualFold(addr[at+1:], s.Domain) {
		return 550, "5.7.1 Relaying denied", 0, "", "", false
	}
	local := strings.ToLower(addr[:at])
	domain := strings.ToLower(s.Domain)
	unknown := func() (int, string, int, string, string, bool) {
		return 550, "5.1.1 User unknown", 0, "", "", false
	}
	limited := func() (int, string, int, string, string, bool) {
		return 451, "4.7.0 Too many messages for this address, try again later", 0, "", "", false
	}
	switch {
	case local == "postmaster" || local == "abuse":
		if s.Admin == "" {
			return 0, "", kindSink, "", local + "@" + domain, true
		}
		if s.hourly.peek("a:admin") >= s.PerHour {
			return limited()
		}
		return 0, "", kindAdmin, s.Admin, local + "@" + domain, true
	case strings.HasPrefix(local, "b-"):
		// Bounces an unsere Envelope-Absender werden angenommen und verworfen
		return 0, "", kindSink, "", local + "@" + domain, true
	case strings.HasPrefix(local, "v-"):
		if !s.Codes.HasVerify(local[2:]) {
			return unknown()
		}
		return 0, "", kindVerify, "", local + "@" + domain, true
	case strings.HasPrefix(local, "stop-"):
		a, valid := normalizeAlias(local[5:])
		if !valid || strings.ContainsRune(local[5:], '@') {
			return unknown()
		}
		if _, found := s.DB.Lookup(a); !found {
			return unknown()
		}
		return 0, "", kindStop, "", "stop-" + a + "@" + domain, true
	}
	a, valid := normalizeAlias(local)
	if !valid || strings.ContainsRune(local, '@') {
		return unknown()
	}
	canon = a + "@" + domain
	target, found := s.DB.Lookup(a)
	if !found {
		return unknown()
	}
	if isPull(target) {
		box, ok := boxFromTarget(target)
		if !ok || s.Boxes == nil {
			return unknown()
		}
		switch err := s.Boxes.State(box, time.Now()); {
		case errors.Is(err, errBoxNoKey):
			return 450, "4.2.1 Mailbox unavailable, try again later", 0, "", "", false
		case err != nil:
			return unknown() // abgelaufen sieht aus wie unbekannt
		}
	}
	if s.hourly.peek("a:"+canon) >= s.PerHour || s.hourly.peek("t:"+target) >= s.PerTarget {
		return limited()
	}
	return 0, "", kindForward, target, canon, true
}

// store legt eine Pull-Mail verschlüsselt ab. Abgelaufen sieht aus wie unbekannt.
func (s *Server) store(ip, target string, msg []byte) (int, string) {
	box, ok := boxFromTarget(target)
	if !ok {
		clear(msg)
		return 451, "4.3.0 Try again later"
	}
	// Ein Absender füllt in der Stunde höchstens PullPerIP, gezählt in KB. Erst zählen, dann prüfen,
	// damit parallele Verbindungen nicht gemeinsam darüber kommen.
	kb := len(msg)>>10 + 1
	if int64(s.pullBytes.add(ip, kb)) > s.PullPerIP>>10 {
		s.pullBytes.add(ip, -kb)
		clear(msg)
		return 451, "4.7.0 Too much mail from you, try again later"
	}
	err := s.Boxes.Store(box, msg, time.Now())
	if err != nil {
		s.pullBytes.add(ip, -kb)
	}
	switch {
	case err == nil:
		return 250, "2.0.0 OK"
	case errors.Is(err, errBoxExpired):
		return 550, "5.1.1 User unknown"
	case errors.Is(err, errBoxNoKey):
		return 450, "4.2.1 Mailbox unavailable, try again later"
	case errors.Is(err, errBoxFull):
		return 452, "4.2.2 Mailbox full"
	case errors.Is(err, errDiskFull):
		return 452, "4.3.1 Insufficient system storage, try again later"
	default:
		return 451, "4.3.0 Try again later"
	}
}

func (s *Server) deliver(target string, msg []byte) (int, string) {
	// Unter der üblichen 10-Minuten-Frist des Absenders bleiben, sonst stellt er doppelt zu
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err := s.Relay.Deliver(ctx, target, msg)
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
// Der Puffer entsteht beim ersten Schreiben einmal in voller Größe: So liegt nie mehr im Speicher als reserviert.
type capped struct {
	b    []byte
	max  int64
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if !c.over {
		if int64(cap(c.b)) < c.max {
			b := make([]byte, len(c.b), c.max)
			copy(b, c.b)
			c.b = b
		}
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
