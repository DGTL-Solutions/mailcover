package api

// The API needs a certificate that browsers trust. Certs gets it from Let's Encrypt over TLS-ALPN-01 on the
// API port itself: no port 80, no other program. Only golang.org/x/crypto/acme, no autocert (it would pull in
// golang.org/x/net). Account key and certificate live in the data directory, 0600.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	certFile    = "cert.pem" // chain, then the private key
	accountFile = "account.key"
)

// Certs keeps the API certificate for exactly one host name and renews it in time.
type Certs struct {
	Host      string
	Dir       string       // e.g. /var/lib/mailcover/acme
	Directory string       // ACME directory, empty = Let's Encrypt
	Client    *http.Client // nil = default
	// Log gets ACME failures, for the operator: they name the host and the CA, never a client. nil = silent.
	Log func(error)

	mu   sync.Mutex
	cert *tls.Certificate
	chal *tls.Certificate // TLS-ALPN-01 answer while an authorization is open
}

// Keep both credentials scoped to the CA. Never import an unscoped certificate:
// it may have been issued by a staging CA for the same host.
func (c *Certs) directoryURL() string {
	if c.Directory == "" {
		return acme.LetsEncryptURL
	}
	return c.Directory
}

func (c *Certs) cacheDir() string {
	return filepath.Join(c.Dir, fmt.Sprintf("%x", sha256.Sum256([]byte(c.directoryURL()))))
}

// TLSConfig serves the certificate, and the challenge certificate to the CA.
func (c *Certs) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1", acme.ALPNProto}, // no h2, see Server.HTTPServer
		GetCertificate: c.getCertificate,
	}
}

func (c *Certs) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), c.Host) {
		return nil, errors.New("unknown server name")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		if c.chal == nil {
			return nil, errors.New("no challenge open")
		}
		return c.chal, nil
	}
	if c.cert == nil {
		return nil, errors.New("no certificate yet")
	}
	return c.cert, nil
}

// Run loads the certificate from disk and renews it when a third of its lifetime is left, until ctx ends.
// A third, not a fixed number of days: Let's Encrypt is shortening the lifetime of its certificates.
// Failures are retried with a growing pause, at most an hour.
func (c *Certs) Run(ctx context.Context) {
	if cert, err := loadCert(filepath.Join(c.cacheDir(), certFile), c.Host); err == nil {
		c.set(cert)
	}
	wait := time.Minute
	for {
		next := time.Hour
		if c.due(time.Now()) {
			octx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			err := c.obtain(octx)
			cancel()
			if err != nil {
				if c.Log != nil {
					c.Log(err)
				}
				// From 2 minutes: Let's Encrypt allows 5 failed validations per host and hour
				next, wait = max(wait, 2*time.Minute), min(wait*2, time.Hour)
			} else {
				wait = time.Minute
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}

func (c *Certs) set(cert *tls.Certificate) {
	c.mu.Lock()
	c.cert = cert
	c.mu.Unlock()
}

func (c *Certs) due(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert == nil {
		return true
	}
	l := c.cert.Leaf
	return now.After(l.NotAfter.Add(-l.NotAfter.Sub(l.NotBefore) / 3))
}

func (c *Certs) obtain(ctx context.Context) error {
	if err := os.MkdirAll(c.cacheDir(), 0o700); err != nil {
		return err
	}
	key, err := loadOrCreateKey(filepath.Join(c.cacheDir(), accountFile))
	if err != nil {
		return err
	}
	cl := &acme.Client{Key: key, DirectoryURL: c.directoryURL(), HTTPClient: c.Client, UserAgent: "mailcover"}
	if _, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("acme account: %w", err)
	}
	o, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(c.Host))
	if err != nil {
		return err
	}
	for _, u := range o.AuthzURLs {
		if err := c.authorize(ctx, cl, u); err != nil {
			return err
		}
	}
	if o, err = cl.WaitOrder(ctx, o.URI); err != nil {
		return err
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: c.Host}, DNSNames: []string{c.Host},
	}, certKey)
	if err != nil {
		return err
	}
	// With the order, not only its finalize URL: a CA that finalizes asynchronously answers without Location,
	// and the order must then be polled at its own URL.
	der, _, err := cl.CreateCertFromOrder(ctx, o, csr, true)
	if err != nil {
		return err
	}
	cert, err := makeCert(der, certKey, c.Host, time.Now())
	if err != nil {
		return err
	}
	// Use it before saving: if the disk refuses, it still serves, and the next try is a renewal at a third of its
	// lifetime, not a new order every few minutes against the CA's weekly limit.
	c.set(cert)
	return saveCert(filepath.Join(c.cacheDir(), certFile), der, certKey)
}

func (c *Certs) authorize(ctx context.Context, cl *acme.Client, u string) error {
	z, err := cl.GetAuthorization(ctx, u)
	if err != nil {
		return err
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	i := slices.IndexFunc(z.Challenges, func(ch *acme.Challenge) bool { return ch.Type == "tls-alpn-01" })
	if i < 0 {
		return errors.New("acme: no tls-alpn-01 challenge offered")
	}
	ch := z.Challenges[i]
	cert, err := cl.TLSALPN01ChallengeCert(ch.Token, c.Host)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.chal = &cert
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.chal = nil
		c.mu.Unlock()
	}()
	if _, err := cl.Accept(ctx, ch); err != nil {
		return err
	}
	_, err = cl.WaitAuthorization(ctx, z.URI)
	return err
}

// makeCert checks the chain from the CA: the leaf must name exactly the host and be valid now.
func makeCert(der [][]byte, key *ecdsa.PrivateKey, host string, now time.Time) (*tls.Certificate, error) {
	if len(der) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return nil, err
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("certificate not valid now")
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("certificate does not match the key")
	}
	return &tls.Certificate{Certificate: der, PrivateKey: key, Leaf: leaf}, nil
}

func saveCert(path string, der [][]byte, key *ecdsa.PrivateKey) error {
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	var b []byte
	for _, d := range der {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})...)
	return writeFile(path, b)
}

func loadCert(path, host string) (*tls.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var der [][]byte
	var key *ecdsa.PrivateKey
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			der = append(der, blk.Bytes)
		case "EC PRIVATE KEY":
			if key, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
				return nil, err
			}
		}
	}
	if key == nil {
		return nil, errors.New("no key in " + path)
	}
	return makeCert(der, key, host, time.Now())
}

func loadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("unreadable " + path)
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

// writeFile replaces the file in one step, 0600, synced.
func writeFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
