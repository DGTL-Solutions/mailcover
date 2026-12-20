package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Against real monero-wallet-rpc (e.g. stagenet), only if set:
//
//	MC_LIVE_WALLETS=http://127.0.0.1:18183,http://127.0.0.1:18184 MC_LIVE_LOGIN=mc:pass go test -run LiveWallet
func TestLiveWallet(t *testing.T) {
	urls := os.Getenv("MC_LIVE_WALLETS")
	if urls == "" {
		t.Skip("MC_LIVE_WALLETS not set")
	}
	user, pass, _ := strings.Cut(os.Getenv("MC_LIVE_LOGIN"), ":")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var hs []uint64
	var ps [][]Payment
	for _, u := range strings.Split(urls, ",") {
		w := &Wallet{URL: u, User: user, Pass: pass}
		h, err := w.Height(ctx)
		if err != nil {
			t.Fatalf("%s: height: %v", u, err)
		}
		p, err := w.Payments(ctx, 0)
		if err != nil {
			t.Fatalf("%s: payments: %v", u, err)
		}
		t.Logf("%s: height %d, %d payments", u, h, len(p))
		hs, ps = append(hs, h), append(ps, p)
		bad := &Wallet{URL: u, User: user, Pass: pass + "x"}
		if _, err := bad.Height(ctx); err == nil {
			t.Fatalf("%s: wrong password accepted", u)
		}
	}
	if len(hs) == 2 {
		got := agreed(ps[0], ps[1], hs[0], hs[1], 10)
		t.Logf("agreed: %d", len(got))
	}
}
