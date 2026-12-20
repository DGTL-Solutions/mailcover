package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func TestApplePackages(t *testing.T) {
	const bundle = "de.mailcover.app"
	t.Setenv("MAILCOVER_APPLE_BUNDLE", bundle)
	t.Setenv("MAILCOVER_APPLE_SANDBOX", "")
	pki := testutil.NewApplePKI(t, true, true)
	verifier := loadApple().WithRoots(pki.Roots)
	now := time.Now()
	for i, tc := range []struct {
		sku     string
		credits uint32
	}{
		{"credits20", 20}, {"credits100", 100}, {"aliases100", 100}, {"aliases500", 500},
	} {
		jws := pki.Sign(t, map[string]any{"transactionId": fmt.Sprint(1000000000 + i), "bundleId": bundle, "productId": bundle + "." + tc.sku,
			"purchaseDate": now.Add(-time.Minute).UnixMilli(), "type": "Consumable", "environment": "Production"})
		purchase, err := verifier.Verify(jws, now)
		if err != nil || purchase.Credits != tc.credits {
			t.Fatalf("%s: got %d credits, err %v", tc.sku, purchase.Credits, err)
		}
	}
}
