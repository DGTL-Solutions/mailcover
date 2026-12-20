package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

// An admin voucher has exactly one valid spelling and is valid for at most maxAdminDays.
func TestAdminVoucherCanonical(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := &Pay{AdminPub: pub}
	now := time.Now()
	v := SignAdminVoucher(priv, 5, now.AddDate(0, 0, 30))
	if c, _, err := p.checkAdmin(v, now); err != nil || c != 5 {
		t.Fatalf("valid: %d %v", c, err)
	}
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	last := strings.IndexByte(alpha, v[len(v)-1])
	for bits := 1; bits < 4; bits++ { // the unused bits in the last character
		w := v[:len(v)-1] + string(alpha[last^bits])
		if _, _, err := p.checkAdmin(w, now); err == nil {
			t.Fatalf("second spelling %s accepted", w)
		}
	}
	if _, _, err := p.checkAdmin(SignAdminVoucher(priv, 5, now.AddDate(0, 0, maxAdminDays+5)), now); err == nil {
		t.Fatal("valid for too long")
	}
}
