// Package api is the HTTPS endpoint for password managers: it creates an alias with an API token.
package api

// Password managers (Bitwarden and the clients that copy it) know a few alias services and let the user
// point them at a self-hosted server. mailcover answers two of those dialects on the same data:
//
//	addy.io      POST /api/v1/aliases          Authorization: Bearer <token>   -> 201 {"data":{"email":…}}
//	SimpleLogin  POST /api/alias/random/new    Authentication: <token>         -> 201 {"alias":…}
//
// That is all it does. The request body (website, note, domain) is read and thrown away, unparsed, and so is
// the query string (SimpleLogin's ?hostname=): the server does not learn for which site an alias is. Nothing is
// logged. HTTP/1.1 only: one request at a time per connection keeps the limits below simple and exact. A token creates aliases to the one
// address sealed in it, under the same daily limit and credit as over SSH (docs/design.md, section 18).

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

const (
	pathAddy   = "/api/v1/aliases"
	pathSL     = "/api/alias/random/new"
	maxBody    = 16 << 10
	maxHeader  = 16 << 10
	reqPerMin  = 30  // every request per IP (IPv6 per /64)
	badPerHour = 200 // wrong tokens per IP; high, a token cannot be guessed, this only stops a flood
	newPerDay  = 20  // per account, the same counter as over SSH
	tryPerDay  = 60  // requests with a valid token per account, made or not: bounds Argon2id for a leaked token
)

// Server answers the API. DB, Domain and PerDay must be set; Host, if set, is the only Host header accepted.
type Server struct {
	DB     *store.DB
	Domain string
	Host   string
	PerDay *limits.Window // shared with the SSH server

	MaxConns, MaxPerIP int

	once    sync.Once
	perMin  *limits.Window
	perHour *limits.Window
	tries   *limits.Window
}

func (s *Server) init() {
	s.perMin, s.perHour, s.tries = limits.NewWindow(time.Minute), limits.NewWindow(time.Hour), limits.NewWindow(24*time.Hour)
	if s.PerDay == nil {
		s.PerDay = limits.NewWindow(24 * time.Hour)
	}
	if s.MaxConns == 0 {
		s.MaxConns = 2048 // an idle connection costs a few KB; few IPs must not be able to fill them
	}
	if s.MaxPerIP == 0 {
		s.MaxPerIP = 8
	}
}

// HTTPServer is the configured server, with timeouts and without any log.
func (s *Server) HTTPServer() *http.Server {
	s.once.Do(s.init)
	return &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // Argon2id may wait for a free slot
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    maxHeader,
		ErrorLog:          log.New(io.Discard, "", 0), // TLS handshake errors would name client addresses
		// A non-nil empty map switches HTTP/2 off: no parallel streams per connection
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
}

// Serve answers over TLS on l, with at most MaxConns connections and MaxPerIP per IP.
func (s *Server) Serve(l net.Listener, certs *Certs) error {
	srv := s.HTTPServer()
	srv.TLSConfig = certs.TLSConfig()
	err := srv.ServeTLS(s.limit(l), "", "")
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.once.Do(s.init)
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// Any origin: the token travels in a header, never in a cookie, so a foreign page gains nothing.
	h.Set("Access-Control-Allow-Origin", "*")

	path := cleanPath(r.URL.Path)
	ip := ipKey(r.RemoteAddr)
	if !s.perMin.Take("req:"+ip, reqPerMin) || s.perHour.Peek("bad:"+ip) >= badPerHour {
		reply(w, path, http.StatusTooManyRequests, "too many requests, try again later")
		return
	}
	if s.Host != "" && !strings.EqualFold(stripPort(r.Host), s.Host) {
		reply(w, path, http.StatusMisdirectedRequest, "unknown host")
		return
	}
	if path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "mailcover API for password managers, see https://"+s.Domain+"\n")
		return
	}
	if path != pathAddy && path != pathSL {
		reply(w, path, http.StatusNotFound, "not found")
		return
	}
	if r.Method == http.MethodOptions {
		h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Authorization, Authentication, Content-Type, Accept, X-Requested-With")
		h.Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		h.Set("Allow", "POST, OPTIONS")
		reply(w, path, http.StatusMethodNotAllowed, "use POST")
		return
	}
	// The body says which website the alias is for. Read up to the limit and forget it.
	if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, maxBody)); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			reply(w, path, http.StatusRequestEntityTooLarge, "request too large")
		} else {
			reply(w, path, http.StatusBadRequest, "request not read")
		}
		return
	}
	tok := token(r, path)
	acct, _, err := s.DB.TokenAccount(tok)
	if err != nil {
		s.perHour.Add("bad:"+ip, 1)
		reply(w, path, http.StatusUnauthorized, "invalid API token")
		return
	}
	day := "new:" + string(acct[:])
	if !s.tries.Take("try:"+string(acct[:]), tryPerDay) || !s.PerDay.Take(day, newPerDay) {
		reply(w, path, http.StatusTooManyRequests, "20 new aliases per day, try again tomorrow")
		return
	}
	alias, _, err := s.DB.NewForToken(r.Context(), tok)
	if err != nil {
		s.PerDay.Add(day, -1) // only made aliases count against the day
	}
	switch {
	case err == nil:
	case errors.Is(err, store.ErrNoCredit):
		reply(w, path, http.StatusPaymentRequired, "no credits left, buy more in the mailcover app or over SSH")
		return
	case errors.Is(err, store.ErrNotVerified):
		reply(w, path, http.StatusForbidden, "the address of this token is no longer confirmed")
		return
	case errors.Is(err, store.ErrBadToken), errors.Is(err, store.ErrNoAccount):
		reply(w, path, http.StatusUnauthorized, "invalid API token")
		return
	case errors.Is(err, store.ErrNoSpace):
		reply(w, path, http.StatusServiceUnavailable, "no free slots right now, try again later")
		return
	default:
		reply(w, path, http.StatusInternalServerError, "try again later")
		return
	}
	email := alias + "@" + s.Domain
	h.Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if path == pathSL {
		json.NewEncoder(w).Encode(map[string]any{"alias": email})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
		"id": alias, "email": email, "local_part": alias, "domain": s.Domain, "active": true,
	}})
}

// token reads the token the way the dialect sends it, and the other way as a fallback.
func token(r *http.Request, path string) string {
	bearer := r.Header.Get("Authorization")
	if len(bearer) > 7 && strings.EqualFold(bearer[:7], "bearer ") {
		bearer = strings.TrimSpace(bearer[7:])
	} else {
		bearer = ""
	}
	sl := strings.TrimSpace(r.Header.Get("Authentication"))
	if path == pathSL && sl != "" || bearer == "" {
		return sl
	}
	return bearer
}

// reply writes an error the way the dialect does: addy.io in "message", SimpleLogin in "error". Only one of
// them: Bitwarden joins both when both are there, and would show the text twice.
func reply(w http.ResponseWriter, path string, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	field := "message"
	if path == pathSL {
		field = "error"
	}
	json.NewEncoder(w).Encode(map[string]string{field: msg})
}

// cleanPath folds repeated slashes and drops a trailing one: a server URL entered with a trailing
// slash gives //api/…, and the client does not follow redirects.
func cleanPath(p string) string {
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "" {
		p = "/"
	}
	return p
}

func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return strings.TrimSuffix(h, ".")
}

func ipKey(remote string) string {
	a, err := net.ResolveTCPAddr("tcp", remote)
	if err != nil {
		return remote
	}
	return limits.IPKey(a)
}

// ---------- Connection limits ----------

func (s *Server) limit(l net.Listener) net.Listener {
	return &limitListener{Listener: l, total: make(chan struct{}, s.MaxConns), perIP: map[string]int{}, max: s.MaxPerIP}
}

type limitListener struct {
	net.Listener
	total chan struct{}
	mu    sync.Mutex
	perIP map[string]int
	max   int
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := limits.IPKey(c.RemoteAddr())
		select {
		case l.total <- struct{}{}:
		default:
			c.Close()
			continue
		}
		l.mu.Lock()
		if l.perIP[ip] >= l.max {
			l.mu.Unlock()
			<-l.total
			c.Close()
			continue
		}
		l.perIP[ip]++
		l.mu.Unlock()
		return &limitConn{Conn: c, l: l, ip: ip}, nil
	}
}

type limitConn struct {
	net.Conn
	l    *limitListener
	ip   string
	once sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.l.mu.Lock()
		if c.l.perIP[c.ip]--; c.l.perIP[c.ip] <= 0 {
			delete(c.l.perIP, c.ip)
		}
		c.l.mu.Unlock()
		<-c.l.total
	})
	return err
}
