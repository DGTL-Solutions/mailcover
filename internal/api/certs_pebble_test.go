package api

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestPebble gets a real certificate from Pebble, the test CA of Let's Encrypt, over TLS-ALPN-01.
// Opt-in: start pebble with "tlsPort": 5001, then
//
//	MAILCOVER_PEBBLE=https://localhost:14000/dir go test ./internal/api -run Pebble
func TestPebble(t *testing.T) {
	dir := os.Getenv("MAILCOVER_PEBBLE")
	if dir == "" {
		t.Skip("MAILCOVER_PEBBLE not set")
	}
	c := &Certs{
		Host: "localhost", Dir: t.TempDir(), Directory: dir,
		// Pebble's own HTTPS certificate is self-signed
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}},
	}
	l, err := tls.Listen("tcp", ":5001", c.TLSConfig()) // Pebble may dial ::1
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
			go func(conn net.Conn) {
				conn.(*tls.Conn).Handshake()
				conn.Close()
			}(conn)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := c.obtain(ctx); err != nil {
		t.Fatal(err)
	}
	if c.due(time.Now()) {
		t.Fatalf("fresh certificate is due: %s to %s", c.cert.Leaf.NotBefore, c.cert.Leaf.NotAfter)
	}
	// Saved, and a restart loads it without asking the CA again
	again, err := loadCert(c.cacheDir()+"/"+certFile, "localhost")
	if err != nil || !again.Leaf.Equal(c.cert.Leaf) {
		t.Fatalf("reload: %v", err)
	}
	// A second order reuses the account
	if err := c.obtain(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("issued by %s, valid until %s", c.cert.Leaf.Issuer.CommonName, c.cert.Leaf.NotAfter)
}
