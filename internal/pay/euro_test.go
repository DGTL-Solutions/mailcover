package pay

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/store"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func TestEuroRates(t *testing.T) {
	const good = `{"error":[],"result":{"XXMRZEUR":{"a":["400.009","1"],"b":["399.12","2"]}}}`
	cents, err := readRate(strings.NewReader(good))
	if err != nil || cents != 40000 {
		t.Fatal(cents, err)
	}
	for _, bad := range []string{"", "{}", strings.Replace(good, "[]", `["offline"]`, 1), strings.Replace(good, "399.12", "100", 1), strings.Replace(good, "399.12", "410", 1), strings.Replace(good, "400.009", "invalid", 1)} {
		if _, err := readRate(strings.NewReader(bad)); !errors.Is(err, errRate) {
			t.Fatalf("accepted %q", bad)
		}
	}
	e := &EuroPrices{}
	now := time.Now()
	for _, r := range []*Rate{nil, {40000, now.Add(-16 * time.Minute)}, {40000, now.Add(time.Hour)}} {
		e.Rate.Store(r)
		if _, err := e.amount(100, now); err != errRate {
			t.Fatal("missing or stale quote accepted")
		}
	}
	e.Rate.Store(&Rate{40000, now})
	if _, err := e.amount(20, now); err == nil {
		t.Fatal("legacy package offered")
	}
}

func TestEuroPriceLock(t *testing.T) {
	db, _ := testutil.NewTestDB(t)
	e := &EuroPrices{DB: db}
	view := &walletView{at: time.Now(), hs: [2]uint64{1000, 1000}, done: make(chan struct{})}
	close(view.done)
	p := &Pay{Euro: e, Wallets: [2]*Wallet{{}, {}}, view: view, Prices: Prices{Now: map[uint32]uint64{20: 15e9, 100: 45e9}}}
	now := time.Now()
	for _, tc := range []struct {
		count  uint32
		amount uint64
	}{{100, 16225000000}, {500, 32475000000}} {
		view.hs = [2]uint64{1000, 1000}
		e.Rate.Store(&Rate{40000, now})
		voucher, amount, err := p.euroQuote(tc.count)
		if err != nil || amount != tc.amount {
			t.Fatal(amount, err)
		}
		raw, _ := store.B32.DecodeString(voucher[2:])
		for _, idx := range []int{0, 19, 25, 34, 51} {
			raw[idx] ^= 1
			if _, _, _, err := e.open("m-" + store.B32.EncodeToString(raw)); err != errVoucher {
				t.Fatal("changed voucher accepted")
			}
			raw[idx] ^= 1
		}
		pid := store.PaymentID(voucher)
		view.hs = [2]uint64{2000, 2000}
		view.confirmed = []Payment{{PaymentID: pid, Height: 1690, Amount: amount - 1}, {PaymentID: pid, Height: 1720, Amount: 1}}
		e.Rate.Store(nil)
		if n, paid, err := p.Check(t.Context(), voucher, now); n != tc.count || paid != amount || err != nil {
			t.Fatal(n, paid, err)
		}
		view.confirmed[1].Height++
		if _, _, err := p.Check(t.Context(), voucher, now); err != errRate {
			t.Fatal(err)
		}
		e.Rate.Store(&Rate{20000, now})
		if _, _, err := p.Check(t.Context(), voucher, now); err == nil || !strings.Contains(err.Error(), "pay the rest") {
			t.Fatal(err)
		}
		view.confirmed[1].Amount += amount
		if n, _, err := p.Check(t.Context(), voucher, now); err != nil || n != tc.count {
			t.Fatal(n, err)
		}
	}
	e.Rate.Store(nil)
	for _, tc := range []struct {
		prefix  string
		credits uint32
		price   uint64
	}{{"g20-", 20, 15e9}, {"g100-", 100, 45e9}} {
		v := tc.prefix + strings.Repeat("a", 26)
		view.confirmed = []Payment{{PaymentID: store.PaymentID(v), Height: 1500, Amount: tc.price}}
		if n, _, err := p.Check(t.Context(), v, now); n != tc.credits || err != nil {
			t.Fatal(n, err)
		}
	}
}
