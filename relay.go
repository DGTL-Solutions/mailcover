package main

// Ausgehende Zustellung. Direkt an den MX des Ziels, nur mit TLS und gültigem Zertifikat.
// Keine Warteschlange: Das Ergebnis geht noch in derselben Verbindung an den Absender zurück.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DeliveryError unterscheidet dauerhafte (5xx) und vorübergehende (4xx) Fehler.
// Der Text geht nie an den Absender, weil er die Zieladresse verraten könnte.
type DeliveryError struct {
	Permanent bool
	Reason    string
}

func (e *DeliveryError) Error() string { return e.Reason }

func temp(format string, a ...any) error {
	return &DeliveryError{Reason: fmt.Sprintf(format, a...)}
}

type Relay struct {
	Hostname string // HELO-Name, z. B. mx.mailcover.de
	Domain   string // für die Envelope-Absender b-…@Domain
	Port     string
	RootCAs  *x509.CertPool // nil = Systemzertifikate
	LookupMX func(ctx context.Context, domain string) ([]*net.MX, error)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	STS      *STSCache     // nil = keine MTA-STS-Prüfung
	Timeout  time.Duration // pro MX
	MinRate  int           // Byte pro Sekunde, die ein Ziel nach den ersten 30 s mindestens annehmen muss

	mu   sync.Mutex
	busy map[string]bool // MX-IPs mit laufender Zustellung, höchstens eine je IP
}

// NewRelay nutzt res für alle Namen (MX, A, MTA-STS). nil = Standard des Systems.
func NewRelay(hostname, domain string, res *net.Resolver) *Relay {
	if res == nil {
		res = net.DefaultResolver
	}
	d := &net.Dialer{Timeout: 30 * time.Second, Resolver: res, Control: publicOnly}
	return &Relay{
		Hostname: hostname,
		Domain:   domain,
		Port:     "25",
		LookupMX: res.LookupMX,
		Dial:     d.DialContext,
		STS:      NewSTSCache(res),
		Timeout:  2 * time.Minute,
		MinRate:  1024,
	}
}

func (r *Relay) Deliver(ctx context.Context, target string, msg []byte) error {
	domain := strings.ToLower(target[strings.LastIndexByte(target, '@')+1:])
	hosts, err := r.mxHosts(ctx, domain)
	if err != nil {
		return err
	}
	var policy *STSPolicy
	if r.STS != nil {
		policy = r.STS.Get(ctx, domain)
	}
	var last error = temp("kein MX erreichbar")
	for _, h := range hosts {
		if policy != nil && policy.Enforce && !policy.Match(h) {
			continue
		}
		err := r.try(ctx, h, target, msg)
		if err == nil {
			return nil
		}
		var de *DeliveryError
		if errors.As(err, &de) && de.Permanent {
			return err
		}
		last = err
	}
	return last
}

func (r *Relay) mxHosts(ctx context.Context, domain string) ([]string, error) {
	mxs, err := r.LookupMX(ctx, domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return []string{domain}, nil // implizierter MX (RFC 5321 5.1)
		}
		if len(mxs) == 0 {
			return nil, temp("MX-Abfrage fehlgeschlagen")
		}
	}
	if len(mxs) == 0 {
		return []string{domain}, nil
	}
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	hosts := make([]string, 0, len(mxs))
	for _, mx := range mxs {
		h := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
		if h == "" {
			return nil, &DeliveryError{Permanent: true, Reason: "Null-MX, Domain nimmt keine Mails an"}
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

func (r *Relay) try(ctx context.Context, host, target string, msg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	conn, err := r.Dial(ctx, "tcp", net.JoinHostPort(host, r.Port))
	if err != nil {
		return temp("verbindung zu %s fehlgeschlagen", host)
	}
	defer conn.Close()
	// Eine Zustellung je MX-IP: Ein langsames Ziel bindet so nur einen Platz
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if !r.claim(ip) {
		return temp("%s ist gerade belegt", host)
	}
	defer r.release(ip)
	dl, _ := ctx.Deadline()
	conn = &paced{Conn: conn, start: time.Now(), rate: r.MinRate, end: dl}
	conn.SetDeadline(dl)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return classify(err)
	}
	defer c.Close()
	if err := c.Hello(r.Hostname); err != nil {
		return classify(err)
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return temp("%s bietet kein STARTTLS", host)
	}
	// Zertifikat muss gültig sein und zum MX-Namen passen. Kein Fallback auf Klartext.
	if err := c.StartTLS(&tls.Config{ServerName: host, RootCAs: r.RootCAs, MinVersion: tls.VersionTLS12}); err != nil {
		return temp("TLS mit %s fehlgeschlagen", host)
	}
	if err := c.Mail(r.bounceAddress()); err != nil {
		return classify(err)
	}
	if err := c.Rcpt(target); err != nil {
		return classify(err)
	}
	w, err := c.Data()
	if err != nil {
		return classify(err)
	}
	if _, err := w.Write(msg); err != nil {
		return temp("schreiben fehlgeschlagen")
	}
	if err := w.Close(); err != nil {
		return classify(err)
	}
	c.Quit()
	return nil
}

func (r *Relay) claim(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy == nil {
		r.busy = map[string]bool{}
	}
	if r.busy[ip] {
		return false
	}
	r.busy[ip] = true
	return true
}

func (r *Relay) release(ip string) {
	r.mu.Lock()
	delete(r.busy, ip)
	r.mu.Unlock()
}

// paced bricht ab, wenn das Ziel nach 30 s weniger als rate Byte pro Sekunde annimmt.
type paced struct {
	net.Conn
	start   time.Time
	end     time.Time
	rate    int
	written int
}

func (p *paced) Write(b []byte) (int, error) {
	if p.rate > 0 {
		dl := p.start.Add(30*time.Second + time.Duration(p.written+len(b))*time.Second/time.Duration(p.rate))
		if !p.end.IsZero() && dl.After(p.end) {
			dl = p.end
		}
		p.Conn.SetWriteDeadline(dl)
	}
	n, err := p.Conn.Write(b)
	p.written += n
	return n, err
}

// Envelope-Absender. Bounces an b-…@ nimmt mailcover an und verwirft sie.
func (r *Relay) bounceAddress() string {
	return "b-" + newAliasLocal()[:12] + "@" + r.Domain
}

func classify(err error) error {
	var tp *textproto.Error
	if errors.As(err, &tp) {
		return &DeliveryError{Permanent: tp.Code >= 500, Reason: strconv.Itoa(tp.Code)}
	}
	return temp("smtp-fehler")
}

// ---------- MTA-STS (RFC 8461), nur im RAM gecacht ----------

type STSPolicy struct {
	Enforce bool
	MX      []string
	Expires time.Time
}

func (p *STSPolicy) Match(host string) bool {
	host = strings.ToLower(host)
	for _, pat := range p.MX {
		pat = strings.ToLower(pat)
		if strings.HasPrefix(pat, "*.") {
			rest := pat[1:] // ".example.com"
			if strings.HasSuffix(host, rest) && !strings.Contains(strings.TrimSuffix(host, rest), ".") {
				return true
			}
		} else if host == pat {
			return true
		}
	}
	return false
}

type STSCache struct {
	mu     sync.Mutex
	m      map[string]*STSPolicy
	Client *http.Client
	TXT    func(ctx context.Context, name string) ([]string, error)
}

func NewSTSCache(res *net.Resolver) *STSCache {
	if res == nil {
		res = net.DefaultResolver
	}
	d := &net.Dialer{Timeout: 15 * time.Second, Resolver: res, Control: publicOnly}
	return &STSCache{
		m: map[string]*STSPolicy{},
		Client: &http.Client{
			Timeout:       15 * time.Second,
			Transport:     &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		TXT: res.LookupTXT,
	}
}

// publicOnly verhindert Verbindungen zu eigenen oder privaten Adressen. MX- und A-Einträge bestimmt
// der Absender-Empfänger, sie dürfen nicht auf 127.0.0.1, das LAN oder den Hoster zeigen.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%s ist keine öffentliche Adresse", ip)
	}
	for _, p := range specialNets {
		if p.Contains(ip) {
			return fmt.Errorf("%s ist keine öffentliche Adresse", ip)
		}
	}
	return nil
}

// specialNets: nicht global erreichbar nach den IANA-Registern für besondere Adressen.
var specialNets = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/128", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fec0::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

// localResolver fragt nur den eigenen Resolver unter addr (z. B. Unbound auf 127.0.0.1:5353).
func localResolver(addr string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

func (s *STSCache) Get(ctx context.Context, domain string) *STSPolicy {
	s.mu.Lock()
	p, ok := s.m[domain]
	s.mu.Unlock()
	if ok && time.Now().Before(p.Expires) {
		return p
	}
	fresh := s.fetch(ctx, domain)
	if fresh == nil {
		return p // abgelaufene Policy ist besser als keine (nil, wenn es nie eine gab)
	}
	p = fresh
	s.mu.Lock()
	if len(s.m) > 1000 {
		s.m = map[string]*STSPolicy{}
	}
	s.m[domain] = p
	s.mu.Unlock()
	return p
}

func (s *STSCache) fetch(ctx context.Context, domain string) *STSPolicy {
	txts, err := s.TXT(ctx, "_mta-sts."+domain)
	if err != nil {
		return nil
	}
	found := false
	for _, t := range txts {
		if strings.HasPrefix(strings.TrimSpace(t), "v=STSv1") {
			found = true
		}
	}
	if !found {
		return nil
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	res, err := s.Client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 64*1024+1))
	if err != nil || len(body) > 64*1024 {
		return nil // zu groß oder abgebrochen: nicht als vollständig nehmen
	}
	return parseSTS(bytes.NewReader(body), time.Now())
}

// parseSTS liest eine Policy nach RFC 8461 3.2. Unvollständig oder doppelt: nil.
func parseSTS(r io.Reader, now time.Time) *STSPolicy {
	p := &STSPolicy{}
	version, mode, maxAge := false, "", int64(-1)
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		k = strings.TrimSpace(k)
		if k != "mx" && seen[k] {
			return nil // doppelte Felder: lieber die alte Policy behalten
		}
		seen[k] = true
		switch k {
		case "version":
			version = v == "STSv1"
		case "mode":
			mode = v
		case "mx":
			if v == "" || strings.ContainsAny(v, " \t/@:") {
				return nil
			}
			p.MX = append(p.MX, v)
		case "max_age":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 && n <= 31557600 {
				maxAge = n // RFC 8461: höchstens ein Jahr
			}
		}
	}
	// RFC 8461 3.2: version, mode, max_age Pflicht, mx bei enforce und testing. Eine unvollständige
	// (etwa abgeschnittene) Policy ersetzt die bisherige nicht.
	if sc.Err() != nil || !version || maxAge < 0 ||
		(mode != "enforce" && mode != "testing" && mode != "none") || (mode != "none" && len(p.MX) == 0) {
		return nil
	}
	p.Enforce = mode == "enforce"
	p.Expires = now.Add(time.Duration(maxAge) * time.Second)
	return p
}

// retryTXT wiederholt eine TXT-Abfrage bei vorübergehenden Fehlern, bis ctx abläuft. Ein kalter
// Resolver braucht für manche Namen länger als eine Runde des Go-Resolvers (zweimal 5 s), löst aber
// im Hintergrund weiter auf: Der nächste Versuch kommt dann aus dem Cache.
func retryTXT(lookup TXTLookup) TXTLookup {
	return func(ctx context.Context, name string) ([]string, error) {
		for {
			r, err := lookup(ctx, name)
			var de *net.DNSError
			if err == nil || errors.As(err, &de) && de.IsNotFound || ctx.Err() != nil {
				return r, err
			}
			select {
			case <-ctx.Done():
				return r, err
			case <-time.After(time.Second):
			}
		}
	}
}
