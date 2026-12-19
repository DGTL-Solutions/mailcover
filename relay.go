package main

// Ausgehende Zustellung. Direkt an den MX des Ziels, nur mit TLS und gültigem Zertifikat.
// Keine Warteschlange: Das Ergebnis geht noch in derselben Verbindung an den Absender zurück.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	STS      *STSCache // nil = keine MTA-STS-Prüfung
	Timeout  time.Duration
}

func NewRelay(hostname, domain string) *Relay {
	d := &net.Dialer{Timeout: 30 * time.Second}
	return &Relay{
		Hostname: hostname,
		Domain:   domain,
		Port:     "25",
		LookupMX: net.DefaultResolver.LookupMX,
		Dial:     d.DialContext,
		STS:      NewSTSCache(),
		Timeout:  5 * time.Minute,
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
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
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

func NewSTSCache() *STSCache {
	return &STSCache{
		m: map[string]*STSPolicy{},
		Client: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		TXT: net.DefaultResolver.LookupTXT,
	}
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
	p := &STSPolicy{}
	version := false
	maxAge := int64(86400) // ohne max_age: ein Tag
	sc := bufio.NewScanner(io.LimitReader(res.Body, 64*1024))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "version":
			version = v == "STSv1"
		case "mode":
			p.Enforce = v == "enforce"
		case "mx":
			p.MX = append(p.MX, v)
		case "max_age":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 && n <= 31557600 {
				maxAge = n // RFC 8461: höchstens ein Jahr
			}
		}
	}
	if !version {
		return nil
	}
	p.Expires = time.Now().Add(time.Duration(maxAge) * time.Second)
	return p
}
