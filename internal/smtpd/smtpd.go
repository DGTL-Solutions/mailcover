// Package smtpd is the inbound SMTP server.
package smtpd

// Inbound SMTP service. Keeps each mail in RAM only, forwards it while the connection is still open
// and only then replies to the sender. Writes nothing to disk, logs nothing.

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

	"github.com/DGTL-Solutions/mailcover/internal/dkim"
	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/pull"
	"github.com/DGTL-Solutions/mailcover/internal/relay"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

type Server struct {
	Hostname  string
	Domain    string
	MaxSize   int64
	MaxConns  int
	MaxPerIP  int
	Inflight  int    // concurrent deliveries in total
	Budget    int64  // memory for mails being delivered, slots by size
	PerHour   int    // delivered mails per alias and hour
	Admin     string // target for abuse@ and postmaster@, empty = discard
	TLS       *tls.Config
	DB        *store.DB
	Codes     *limits.Codes
	TXT       dkim.TXTLookup
	Boxes     *pull.Boxes // pull mailboxes, nil = pull off
	PullPerIP int64       // pull bytes per sender IP and hour, 0 = pull.PerIP
	Relay     interface {
		Deliver(context.Context, string, []byte) error
	}
	conns      chan struct{}
	inflight   chan struct{}
	mem        budget
	mu         sync.Mutex
	perIP      map[string]int
	hourly     *limits.Window
	pullBytes  *limits.Window // pull bytes per sender IP and hour
	cmdTimout  time.Duration  // timeout per command inside a transaction
	idleTimout time.Duration  // timeout per command outside a transaction
	mailTimout time.Duration  // until the first MAIL, after that the full session duration applies
	dataGrace  time.Duration  // after that DATA must arrive at minDataRate
}

const (
	dataPerIP   = 2    // concurrent mails being received per sender (IPv6 per /64) that hold a slot and memory
	minDataRate = 1024 // minimum bytes per second a sender must send in DATA after dataGrace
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
		// MemoryMax 512 MiB: mails 160, plus 2 pull fetches (up to 25 MB each), 2 Argon2 (64 MiB each), rest runtime
		s.Budget = 160 << 20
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
		s.PullPerIP = pull.PerIP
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
	s.hourly = limits.NewWindow(time.Hour)
	s.pullBytes = limits.NewWindow(time.Hour)
	s.mem.free = s.Budget
}

// WatchDB reloads as soon as the CLI has changed the file.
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
	// Short until the first MAIL (which requires TLS), after that the hard limit per session
	end := now.Add(s.mailTimout)
	c.SetWriteDeadline(end)
	(&session{s: s, conn: c, end: end, full: now.Add(30 * time.Minute), ip: limits.IPKey(c.RemoteAddr())}).run()
}

// hold counts one use per key, at most max at a time.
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
	kind     int    // what happens to the mail, see route
	target   string // target for kindForward
	sender   bool   // envelope sender not empty
	size     int64  // announced size (SIZE), 0 = unknown
	hasRcpt  bool
	errCount int
	end      time.Time // end of the session, applies to every read deadline
	full     time.Time // end of the session from the first MAIL on
	ip       string    // sender, IPv6 per /64
	err      error     // write error: end the session
}

func (ss *session) reply(code int, text string) {
	fmt.Fprintf(ss.bw, "%d %s\r\n", code, text)
	if err := ss.bw.Flush(); err != nil {
		ss.err = err
	}
}

// readDeadline sets a read deadline, at most until the end of the session.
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

// readLine reads at most 4 KB per line, longer lines end the session.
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
				return // plaintext after STARTTLS must never slip into the TLS session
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
				// Without TLS mailcover accepts nothing. So nothing ever travels in plaintext.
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
				// All that is kept of the sender is whether it is empty (bounces must not confirm anything)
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
				// One recipient per delivery, so every result maps back unambiguously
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

// data accepts a mail. Forwards need a free delivery slot and memory by size;
// confirmation and stop mails are small. The bounce sink reads into nothing.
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
		if strings.HasPrefix(ss.target, store.PullPrefix) {
			need *= 2 // plaintext and ciphertext are briefly in memory at the same time
		}
		// A single sender cannot hold all slots and all of the memory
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
		// The only changes to the mail: header lines at the top with the alias and the stop address, so the recipient
		// always sees what it came through (also with BCC and lists). New header lines are not
		// DKIM-signed, the sender's signature stays valid.
		// Plus how the recipient turns the alias off, even without an account.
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
		// Bare CR or LF allow SMTP smuggling (RFC 5321 2.3.8), reject like Postfix
		ss.reply(550, "5.6.0 Bare CR or LF not allowed")
	case buf == nil:
		ss.reply(250, "2.0.0 OK") // bounce sink: accept and forget
	case buf.over:
		ss.reply(552, "5.3.4 Message too big")
	case ss.kind == kindVerify || ss.kind == kindStop:
		ss.reply(ss.s.confirm(ss.kind, ss.rcpt, ss.sender, buf.b))
	case len(buf.b) > hdr && (buf.b[hdr] == ' ' || buf.b[hdr] == '\t'):
		ss.reply(550, "5.6.0 Malformed header") // would fold into our header line
	default:
		var code int
		var text string
		// Nothing here depends on other mail to the same target (no waiting, no per-target counter):
		// otherwise a sender could tell from the reply or its timing that two aliases share a target.
		if store.IsPull(ss.target) {
			code, text = s.store(ss.ip, ss.target, buf.b)
		} else {
			code, text = s.deliver(ss.target, buf.b)
		}
		if code == 250 {
			key := "a:" + ss.rcpt
			if ss.kind == kindAdmin {
				key = "a:admin"
			}
			s.hourly.Add(key, 1)
		}
		ss.reply(code, text)
	}
}

// confirm checks a confirmation or stop mail via DKIM. The token is valid for one attempt only.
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
		from, err := dkim.CheckSignedMail(ctx, msg, to, "mailcover "+p.Code, time.Now(), s.TXT)
		if errors.Is(err, dkim.ErrTemp) {
			// Only DNS was unavailable: the token stays, the sender delivers again later
			return 451, "4.4.3 Try again later"
		}
		// Otherwise the token is valid for exactly one attempt
		if _, ok := s.Codes.TakeVerify(token); !ok || err != nil || s.DB.AddAddress(p.Acct, from) != nil {
			return 550, "5.7.1 Not confirmed"
		}
		return 250, "2.0.0 Confirmed"
	default:
		if !sender {
			return 550, "5.7.1 Not confirmed"
		}
		// The subject names the alias and is signed: so a stop mail applies to this one alias only
		alias := strings.TrimPrefix(local, "stop-")
		from, err := dkim.CheckSignedMail(ctx, msg, to, "mailcover stop "+alias, time.Now(), s.TXT)
		if errors.Is(err, dkim.ErrTemp) {
			return 451, "4.4.3 Try again later"
		}
		if err != nil || s.DB.DropAlias(alias, from) != nil {
			return 550, "5.7.1 Not confirmed"
		}
		return 250, "2.0.0 Alias deleted"
	}
}

// readData reads the DATA part up to the line ".", strictly per RFC 5321: line end only CRLF.
// The mail goes to w with LF line endings and without dot-stuffing. bare reports bare CR or LF;
// the mail is then read to the end so the protocol stays in sync, but it is not delivered.
func readData(r io.ByteReader, w io.Writer) (bare bool, err error) {
	out := make([]byte, 0, 4096)
	bol, dot, cr := true, false, false // start of line, line so far only ".", CR seen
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
			bol, dot = false, true // remove dot-stuffing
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

// pacedData aborts DATA when less than minDataRate arrives after the grace period.
// So nobody holds a slot and memory without actually sending the mail.
type pacedData struct {
	br    *bufio.Reader
	conn  net.Conn
	start time.Time // end of the grace period
	end   time.Time // latest deadline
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

// route checks the recipient. Unknown, blocked and "never existed" look the same.
// canon is the recipient in canonical spelling; counting uses it and it goes into the header line.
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
		if s.hourly.Peek("a:admin") >= s.PerHour {
			return limited()
		}
		return 0, "", kindAdmin, s.Admin, local + "@" + domain, true
	case strings.HasPrefix(local, "b-"):
		// Bounces to our envelope senders are accepted and discarded
		return 0, "", kindSink, "", local + "@" + domain, true
	case strings.HasPrefix(local, "v-"):
		if !s.Codes.HasVerify(local[2:]) {
			return unknown()
		}
		return 0, "", kindVerify, "", local + "@" + domain, true
	case strings.HasPrefix(local, "stop-"):
		a, valid := store.NormalizeAlias(local[5:])
		if !valid || strings.ContainsRune(local[5:], '@') {
			return unknown()
		}
		if _, found := s.DB.Lookup(a); !found {
			return unknown()
		}
		return 0, "", kindStop, "", "stop-" + a + "@" + domain, true
	}
	a, valid := store.NormalizeAlias(local)
	if !valid || strings.ContainsRune(local, '@') {
		return unknown()
	}
	canon = a + "@" + domain
	target, found := s.DB.Lookup(a)
	if !found {
		return unknown()
	}
	if store.IsPull(target) {
		box, ok := store.BoxFromTarget(target)
		if !ok || s.Boxes == nil {
			return unknown()
		}
		switch err := s.Boxes.State(box, time.Now()); {
		case errors.Is(err, pull.ErrBoxNoKey):
			return 450, "4.2.1 Mailbox unavailable, try again later", 0, "", "", false
		case err != nil:
			return unknown() // expired looks like unknown
		}
	}
	if s.hourly.Peek("a:"+canon) >= s.PerHour {
		return limited()
	}
	return 0, "", kindForward, target, canon, true
}

// store saves a pull mail encrypted. Expired looks like unknown.
func (s *Server) store(ip, target string, msg []byte) (int, string) {
	box, ok := store.BoxFromTarget(target)
	if !ok {
		clear(msg)
		return 451, "4.3.0 Try again later"
	}
	// A sender fills at most PullPerIP per hour, counted in KB. Count first, then check,
	// so parallel connections cannot exceed it together.
	kb := len(msg)>>10 + 1
	if int64(s.pullBytes.Add(ip, kb)) > s.PullPerIP>>10 {
		s.pullBytes.Add(ip, -kb)
		clear(msg)
		return 451, "4.7.0 Too much mail from you, try again later"
	}
	err := s.Boxes.Store(box, msg, time.Now())
	if err != nil {
		s.pullBytes.Add(ip, -kb)
	}
	switch {
	case err == nil:
		return 250, "2.0.0 OK"
	case errors.Is(err, pull.ErrBoxExpired):
		return 550, "5.1.1 User unknown"
	case errors.Is(err, pull.ErrBoxNoKey):
		return 450, "4.2.1 Mailbox unavailable, try again later"
	case errors.Is(err, pull.ErrBoxFull):
		return 452, "4.2.2 Mailbox full"
	case errors.Is(err, pull.ErrDiskFull):
		return 452, "4.3.1 Insufficient system storage, try again later"
	default:
		return 451, "4.3.0 Try again later"
	}
}

func (s *Server) deliver(target string, msg []byte) (int, string) {
	// Stay below the sender's usual 10-minute timeout, otherwise it delivers twice
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err := s.Relay.Deliver(ctx, target, msg)
	if err == nil {
		return 250, "2.0.0 OK"
	}
	var de *relay.DeliveryError
	if errors.As(err, &de) && de.Permanent {
		return 550, "5.7.1 Delivery failed"
	}
	return 451, "4.4.1 Try again later"
}

// capped collects the mail up to the size limit and discards the rest (the protocol must keep going).
// The buffer is created once at full size on the first write: so memory never holds more than reserved.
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
	// strip source routes (@a,@b:user@x)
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
