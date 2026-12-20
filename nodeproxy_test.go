package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Der Proxy prüft Zertifikat und Hostnamen; die Wallet spricht HTTP mit ihm.
func TestNodeProxy(t *testing.T) {
	node := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"height":42}`)
	}))
	defer node.Close()
	roots := node.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	start := func(name string) string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		p := &nodeProxy{target: node.Listener.Addr().String(), tls: &tls.Config{ServerName: name, RootCAs: roots}}
		go p.serve(l)
		t.Cleanup(func() { l.Close() })
		return l.Addr().String()
	}
	get := func(addr string) (string, error) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return "", err
		}
		defer c.Close()
		io.WriteString(c, "GET /get_height HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return "", err
		}
		b, _ := io.ReadAll(res.Body)
		return string(b), nil
	}
	// httptest-Zertifikat gilt für example.com
	if body, err := get(start("example.com")); err != nil || !strings.Contains(body, "42") {
		t.Fatalf("richtiger Name: %q %v", body, err)
	}
	if body, err := get(start("node.example.org")); err == nil {
		t.Fatalf("falscher Name angenommen: %q", body)
	}
	if body, err := get((func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		p := &nodeProxy{target: node.Listener.Addr().String(), tls: &tls.Config{ServerName: "example.com"}}
		go p.serve(l)
		t.Cleanup(func() { l.Close() })
		return l.Addr().String()
	})()); err == nil {
		t.Fatalf("unbekannte CA angenommen: %q", body)
	}
}
