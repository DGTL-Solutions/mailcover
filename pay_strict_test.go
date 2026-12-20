package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

// Ein Admin-Gutschein hat genau eine gültige Schreibweise und gilt höchstens maxAdminDays.
func TestAdminVoucherCanonical(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := &Pay{AdminPub: pub}
	now := time.Now()
	v := SignAdminVoucher(priv, 5, now.AddDate(0, 0, 30))
	if c, _, err := p.checkAdmin(v, now); err != nil || c != 5 {
		t.Fatalf("gültig: %d %v", c, err)
	}
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	last := strings.IndexByte(alpha, v[len(v)-1])
	for bits := 1; bits < 4; bits++ { // die unbenutzten Bits im letzten Zeichen
		w := v[:len(v)-1] + string(alpha[last^bits])
		if _, _, err := p.checkAdmin(w, now); err == nil {
			t.Fatalf("zweite Schreibweise %s angenommen", w)
		}
	}
	if _, _, err := p.checkAdmin(SignAdminVoucher(priv, 5, now.AddDate(0, 0, maxAdminDays+5)), now); err == nil {
		t.Fatal("zu lange gültig")
	}
}

// Bezahlte Gutscheine sind zusätzlich unter ihrer Zahl-ID verbraucht.
func TestVoucherKeysPaymentID(t *testing.T) {
	if k := voucherKeys("a-xyz"); len(k) != 1 {
		t.Fatal(k)
	}
	k := voucherKeys("s-abc")
	if len(k) != 2 || !strings.HasPrefix(k[1], "pid:") || k[1] != voucherKeys("s-abc")[1] {
		t.Fatal(k)
	}
	db, _ := newTestDB(t)
	db.Redeem(testPub(), "s-abc", 1, 1, time.Now())
	if !db.VoucherUsed("s-abc") {
		t.Fatal("nicht vermerkt")
	}
}
