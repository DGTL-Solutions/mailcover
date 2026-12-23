package devicecheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testKey(t *testing.T) []byte {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestClaim(t *testing.T) {
	set := map[string]bool{}
	apple := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token string `json:"device_token"`
			Bit0  bool   `json:"bit0"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		switch {
		case len(strings.Split(r.Header.Get("Authorization"), ".")) != 3:
			w.WriteHeader(http.StatusUnauthorized)
		case in.Token == "YmFk":
			w.WriteHeader(http.StatusBadRequest)
		case r.URL.Path == "/v1/update_two_bits":
			set[in.Token] = in.Bit0
		case set[in.Token]:
			io.WriteString(w, `{"bit0":true,"bit1":false,"last_update_time":"2026-12"}`)
		default:
			io.WriteString(w, "Failed to find bit state")
		}
	}))
	defer apple.Close()
	c, err := New(testKey(t), "ABCDE12345", "TEAM123456")
	if err != nil {
		t.Fatal(err)
	}
	c.Base = apple.URL
	if err := c.Claim("Z29vZA=="); err != nil {
		t.Fatal(err)
	}
	if err := c.Claim("Z29vZA=="); !errors.Is(err, ErrUsed) {
		t.Fatalf("second claim: %v", err)
	}
	for _, bad := range []string{"", "not base64!", "YmFk"} {
		if err := c.Claim(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}
