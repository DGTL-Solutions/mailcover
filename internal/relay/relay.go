// Package relay delivers mail to the target address over SMTP with mandatory TLS.
package relay

// Outbound delivery. Directly to the target's MX, only with TLS and a valid certificate.
// No queue: the result goes back to the sender within the same connection.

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

	"github.com/DGTL-Solutions/mailcover/internal/dkim"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

// DeliveryError distinguishes permanent (5xx) from temporary (4xx) failures.
// The text never goes to the sender, because it could reveal the target address.
type DeliveryError struct {
	Permanent bool
	Reason    string
}

func (e *DeliveryError) Error() string { return e.Reason }

func temp(format string, a ...any) error {
	return &DeliveryError{Reason: fmt.Sprintf(format, a...)}
}

type Relay struct {
	Hostname string // HELO name, e.g. mx.mailcover.de
	Domain   string // for the envelope senders b-…@Domain
	Port     string
	RootCAs  *x509.CertPool // nil = system certificates
	LookupMX func(ctx context.Context, domain string) ([]*net.MX, error)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	STS      *STSCache     // nil = no MTA-STS check
	Timeout  time.Duration // per MX
	MinRate  int           // bytes per second a target must accept at least after the first 30 s

	mu   sync.Mutex
	busy map[string]bool // MX IPs with a delivery in progress, at most one per IP
}

// NewRelay uses res for all names (MX, A, MTA-STS). nil = system default.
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
	var last error = temp("no MX reachable")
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
			return []string{domain}, nil // implicit MX (RFC 5321 5.1)
		}
		if len(mxs) == 0 {
			return nil, temp("MX lookup failed")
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
			return nil, &DeliveryError{Permanent: true, Reason: "null MX, domain accepts no mail"}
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
		return temp("connection to %s failed", host)
	}
	defer conn.Close()
	// One delivery per MX IP: a slow target thus ties up only one slot
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if !r.claim(ip) {
		return temp("%s is busy right now", host)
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
		return temp("%s does not offer STARTTLS", host)
	}
	// The certificate must be valid and match the MX name. No fallback to plaintext.
	if err := c.StartTLS(&tls.Config{ServerName: host, RootCAs: r.RootCAs, MinVersion: tls.VersionTLS12}); err != nil {
		return temp("TLS with %s failed", host)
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
		return temp("write failed")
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

// paced aborts when the target accepts fewer than rate bytes per second after 30 s.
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

// Envelope sender. mailcover accepts bounces to b-…@ and discards them.
func (r *Relay) bounceAddress() string {
	return "b-" + store.NewAliasLocal()[:12] + "@" + r.Domain
}

func classify(err error) error {
	var tp *textproto.Error
	if errors.As(err, &tp) {
		return &DeliveryError{Permanent: tp.Code >= 500, Reason: strconv.Itoa(tp.Code)}
	}
	return temp("smtp error")
}

// ---------- MTA-STS (RFC 8461), cached in RAM only ----------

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

// publicOnly prevents connections to our own or private addresses. MX and A records are controlled
// by the recipient chosen by the sender; they must not point to 127.0.0.1, the LAN or the hoster.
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
		return fmt.Errorf("%s is not a public address", ip)
	}
	for _, p := range specialNets {
		if p.Contains(ip) {
			return fmt.Errorf("%s is not a public address", ip)
		}
	}
	return nil
}

// specialNets: not globally reachable according to the IANA special-purpose address registries.
var specialNets = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/128", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fec0::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

// LocalResolver queries only our own resolver at addr (e.g. Unbound on 127.0.0.1:5353).
func LocalResolver(addr string) *net.Resolver {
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
		return p // an expired policy is better than none (nil if there never was one)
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
		return nil // too large or aborted: do not treat as complete
	}
	return parseSTS(bytes.NewReader(body), time.Now())
}

// parseSTS reads a policy per RFC 8461 3.2. Incomplete or duplicated: nil.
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
			return nil // duplicate fields: better keep the old policy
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
				maxAge = n // RFC 8461: at most one year
			}
		}
	}
	// RFC 8461 3.2: version, mode, max_age required, mx for enforce and testing. An incomplete
	// (e.g. truncated) policy does not replace the previous one.
	if sc.Err() != nil || !version || maxAge < 0 ||
		(mode != "enforce" && mode != "testing" && mode != "none") || (mode != "none" && len(p.MX) == 0) {
		return nil
	}
	p.Enforce = mode == "enforce"
	p.Expires = now.Add(time.Duration(maxAge) * time.Second)
	return p
}

// RetryTXT repeats a TXT query on temporary errors until ctx expires. A cold resolver
// needs longer than one round of the Go resolver (twice 5 s) for some names, but keeps
// resolving in the background: the next attempt is then served from the cache.
func RetryTXT(lookup dkim.TXTLookup) dkim.TXTLookup {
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
