package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func selfSigned(t *testing.T, host string, notAfter time.Time) ([][]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{der}, key
}

func TestMakeCert(t *testing.T) {
	now := time.Now()
	der, key := selfSigned(t, "api.mailcover.test", now.AddDate(0, 3, 0))
	if _, err := makeCert(der, key, "api.mailcover.test", now); err != nil {
		t.Fatal(err)
	}
	if _, err := makeCert(der, key, "other.mailcover.test", now); err == nil {
		t.Fatal("wrong host accepted")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := makeCert(der, other, "api.mailcover.test", now); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := makeCert(der, key, "api.mailcover.test", now.AddDate(1, 0, 0)); err == nil {
		t.Fatal("expired certificate accepted")
	}
	if _, err := makeCert(nil, key, "api.mailcover.test", now); err == nil {
		t.Fatal("empty chain accepted")
	}
}

func TestCertFiles(t *testing.T) {
	dir := t.TempDir()
	der, key := selfSigned(t, "api.mailcover.test", time.Now().AddDate(0, 3, 0))
	p := filepath.Join(dir, certFile)
	if err := saveCert(p, der, key); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	c, err := loadCert(p, "api.mailcover.test")
	if err != nil || !c.Leaf.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatalf("load: %v", err)
	}
	if _, err := loadCert(p, "other.test"); err == nil {
		t.Fatal("loaded for another host")
	}
	// The account key is made once and then kept
	k1, err := loadOrCreateKey(filepath.Join(dir, accountFile))
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := loadOrCreateKey(filepath.Join(dir, accountFile))
	if !k1.Equal(k2) {
		t.Fatal("account key changed")
	}
	if st, _ := os.Stat(filepath.Join(dir, accountFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("account key mode %v", st.Mode())
	}
}

func TestRenewalDue(t *testing.T) {
	c := &Certs{Host: "api.mailcover.test"}
	now := time.Now()
	if !c.due(now) {
		t.Fatal("no certificate, not due")
	}
	// selfSigned starts an hour ago: 90 days and an hour of lifetime, due a third before the end
	der, key := selfSigned(t, c.Host, now.AddDate(0, 0, 90))
	cert, _ := makeCert(der, key, c.Host, now)
	c.set(cert)
	if c.due(now.AddDate(0, 0, 59)) {
		t.Fatal("31 days left, due")
	}
	if !c.due(now.AddDate(0, 0, 61)) {
		t.Fatal("29 days left, not due")
	}
	// A six-day certificate is due after four days
	der, key = selfSigned(t, c.Host, now.Add(6*24*time.Hour))
	cert, _ = makeCert(der, key, c.Host, now)
	c.set(cert)
	if c.due(now.Add(3*24*time.Hour)) || !c.due(now.Add(5*24*time.Hour)) {
		t.Fatal("short certificate")
	}
}

// The handshake: the certificate only for the API host, the challenge certificate only to acme-tls/1.
func TestHandshake(t *testing.T) {
	c := &Certs{Host: "api.mailcover.test"}
	l, err := tls.Listen("tcp", "127.0.0.1:0", c.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				conn.(*tls.Conn).Handshake()
				conn.Close()
			}()
		}
	}()
	dial := func(sni string, protos ...string) (*x509.Certificate, error) {
		conn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: sni, NextProtos: protos, InsecureSkipVerify: true})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0], nil
	}
	if _, err := dial("api.mailcover.test"); err == nil {
		t.Fatal("handshake without a certificate")
	}
	now := time.Now()
	der, key := selfSigned(t, c.Host, now.AddDate(0, 3, 0))
	cert, _ := makeCert(der, key, c.Host, now)
	c.set(cert)
	if leaf, err := dial("api.mailcover.test"); err != nil || hasACMEExt(leaf) {
		t.Fatalf("API host: %v", err)
	}
	if _, err := dial("mx.mailcover.test"); err == nil {
		t.Fatal("certificate for another name")
	}
	if _, err := dial("api.mailcover.test", acme.ALPNProto); err == nil {
		t.Fatal("challenge answered without one open")
	}
	chal, err := (&acme.Client{Key: key}).TLSALPN01ChallengeCert("token", c.Host)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.chal = &chal
	c.mu.Unlock()
	leaf, err := dial("api.mailcover.test", acme.ALPNProto)
	if err != nil || !hasACMEExt(leaf) {
		t.Fatalf("challenge: %v", err)
	}
	if leaf, err := dial("api.mailcover.test", "h2", "http/1.1"); err != nil || hasACMEExt(leaf) {
		t.Fatalf("normal client during a challenge: %v", err)
	}
}

// hasACMEExt: the acmeIdentifier extension (RFC 8737) marks a challenge certificate.
func hasACMEExt(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.String() == "1.3.6.1.5.5.7.1.31" {
			return true
		}
	}
	return false
}
