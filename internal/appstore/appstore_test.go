package appstore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func tx(now time.Time) map[string]any {
	return map[string]any{"transactionId": "2000000123", "bundleId": "de.mailcover.app", "productId": "de.mailcover.app.credits20",
		"purchaseDate": now.Add(-time.Minute).UnixMilli(), "type": "Consumable", "environment": "Production", "quantity": 1}
}

func verifier(p *testutil.ApplePKI, sandbox bool) *Verifier {
	return New("de.mailcover.app", map[string]uint32{"de.mailcover.app.credits20": 20, "de.mailcover.app.credits100": 100}, sandbox).WithRoots(p.Roots)
}

func TestVerify(t *testing.T) {
	now := time.Now()
	p := testutil.NewApplePKI(t, true, true)
	got, err := verifier(p, false).Verify(p.Sign(t, tx(now)), now)
	if err != nil {
		t.Fatal(err)
	}
	if got.TransactionID != "2000000123" || got.Credits != 20 || got.Sandbox {
		t.Fatalf("%+v", got)
	}
}

func TestVerifyRejects(t *testing.T) {
	now := time.Now()
	p := testutil.NewApplePKI(t, true, true)
	v := verifier(p, false)
	change := func(k string, val any) string {
		m := tx(now)
		if val == nil {
			delete(m, k)
		} else {
			m[k] = val
		}
		return p.Sign(t, m)
	}
	cases := []struct {
		name string
		jws  string
		want error
	}{
		{"other app", change("bundleId", "com.example.other"), ErrInvalid},
		{"unknown product", change("productId", "de.mailcover.app.pull"), ErrProduct},
		{"not consumable", change("type", "Non-Consumable"), ErrProduct},
		{"refunded", change("revocationDate", now.UnixMilli()), ErrRefunded},
		{"sandbox", change("environment", "Sandbox"), ErrSandbox},
		{"too old", change("purchaseDate", now.Add(-MaxAge-time.Hour).UnixMilli()), ErrExpired},
		{"no transaction", change("transactionId", nil), ErrInvalid},
		{"garbage", "a.b.c", ErrInvalid},
	}
	for _, c := range cases {
		if _, err := v.Verify(c.jws, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}

	// A changed payload breaks the signature
	good := p.Sign(t, tx(now))
	parts := strings.Split(good, ".")
	m := tx(now)
	m["productId"] = "de.mailcover.app.credits100"
	b, _ := json.Marshal(m)
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + parts[2]
	if _, err := v.Verify(forged, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("forged payload: %v", err)
	}
	// Signed by a chain that doesn't end in the trusted root
	if _, err := verifier(p, false).WithRoots(p.OtherRoot).Verify(good, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("untrusted root: %v", err)
	}
	// Apple's markers are required on leaf and intermediate
	for _, q := range []*testutil.ApplePKI{testutil.NewApplePKI(t, false, true), testutil.NewApplePKI(t, true, false)} {
		if _, err := verifier(q, false).Verify(q.Sign(t, tx(now)), now); !errors.Is(err, ErrInvalid) {
			t.Errorf("missing marker: %v", err)
		}
	}
	// Sandbox only when switched on
	if got, err := verifier(p, true).Verify(change("environment", "Sandbox"), now); err != nil || !got.Sandbox {
		t.Errorf("sandbox allowed: %v", err)
	}
}

func TestAppleRoot(t *testing.T) {
	pool := AppleRoots()
	if pool == nil || !strings.Contains(string(appleRootPEM), "BEGIN CERTIFICATE") {
		t.Fatal("no root")
	}
	// The embedded root is Apple Root CA - G3 (SHA-256 fingerprint from apple.com/certificateauthority)
	block, _ := pem.Decode(appleRootPEM)
	sum := sha256.Sum256(block.Bytes)
	const want = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("root fingerprint %s", got)
	}
}

func TestVerifyPull(t *testing.T) {
	now := time.Now()
	p := testutil.NewApplePKI(t, true, true)
	v := verifier(p, false)
	v.Pull = map[string]bool{"de.mailcover.app.pull1y": true}
	m := tx(now)
	m["productId"], m["type"] = "de.mailcover.app.pull1y", "Non-Renewing Subscription"
	got, err := v.Verify(p.Sign(t, m), now)
	if err != nil || !got.Pull || got.Credits != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	// A pull year is only ever a non-renewing subscription, one at a time; a consumable is never a pull year
	m["type"] = "Consumable"
	if _, err := v.Verify(p.Sign(t, m), now); !errors.Is(err, ErrProduct) {
		t.Errorf("pull as consumable: %v", err)
	}
	m["type"], m["quantity"] = "Non-Renewing Subscription", 2
	if _, err := v.Verify(p.Sign(t, m), now); !errors.Is(err, ErrInvalid) {
		t.Errorf("two pull years: %v", err)
	}
	c := tx(now)
	c["type"] = "Non-Renewing Subscription"
	if _, err := v.Verify(p.Sign(t, c), now); !errors.Is(err, ErrProduct) {
		t.Errorf("credits as subscription: %v", err)
	}
}
