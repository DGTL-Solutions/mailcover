package pay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/store"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

// ---------- Base58 ----------

func TestBase58RoundTrip(t *testing.T) {
	for n := range 70 {
		b := make([]byte, n)
		rand.Read(b)
		if n%7 == 0 {
			clear(b) // leading zeros
		}
		s := b58Encode(b)
		got, err := b58Decode(s)
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("n=%d: %x → %q → %x, %v", n, b, s, got, err)
		}
		if want := n/8*11 + b58Sizes[n%8]; len(s) != want {
			t.Fatalf("n=%d: length %d, want %d", n, len(s), want)
		}
	}
	// Known value: 8 × 0xff = 2^64-1 as one block.
	if s := b58Encode(bytes.Repeat([]byte{0xff}, 8)); s != "jpXCZedGfVQ" {
		t.Fatalf("max-block %q", s)
	}
}

func TestBase58Errors(t *testing.T) {
	for _, s := range []string{
		"0", "11111111110", "O1", "I1", "l1", "1 ", // invalid characters
		"1", "1111", "11111111", "111111111111", // invalid block lengths (1, 4, 8, 11+1)
		"zz",          // 3363 > 255
		"zzzzzzzzzzz", // 58^11-1 > 2^64-1
		"jpXCZedGfVR", // 2^64
		"5R",          // 2 characters, 1 byte: 256
		"LUw",         // 3 characters, 2 bytes: 65536
	} {
		if b, err := b58Decode(s); err == nil {
			t.Errorf("%q: no error, %x", s, b)
		}
	}
	if b, err := b58Decode("LUv"); err != nil || !bytes.Equal(b, []byte{0xff, 0xff}) {
		t.Errorf("LUv: %x %v", b, err)
	}
}

// ---------- Addresses ----------

// Vectors from monero-python, tests/test_address.py:
// https://github.com/monero-ecosystem/monero-python/blob/master/tests/test_address.py
var integratedVectors = []struct {
	name, std, integrated, spend, view, pid string
	net                                     moneroNet
}{
	{
		"mainnet",
		"47ewoP19TN7JEEnFKUJHAYhGxkeTRH82sf36giEp9AcNfDBfkAtRLX7A6rZz18bbNHPNV7ex6WYbMN3aKisFRJZ8Ebsmgef",
		"4HMcpBpe4ddJEEnFKUJHAYhGxkeTRH82sf36giEp9AcNfDBfkAtRLX7A6rZz18bbNHPNV7ex6WYbMN3aKisFRJZ8M7yKhzQhKW3ECCLWQw",
		"9f2a76d879aaf0670039dc8dbdca01f0ca26a2f6d93268e3674666bfdc5957e4",
		"716cfc7da7e6ce366935c55747839a85be798037ab189c7dd0f10b7f1690cb78",
		"4a6f686e47616c74",
		Mainnet,
	},
	{
		"stagenet",
		"52jzuBBUMty3xPL3JsQxGP74LDuV6E1LS8Zda1PbdqQjGzFmH6N9ep9McbFKMALujVT9S5mKpbEgC5VPhfoAiVj8LdAqbp6",
		"5CSfuyzxyAV3xPL3JsQxGP74LDuV6E1LS8Zda1PbdqQjGzFmH6N9ep9McbFKMALujVT9S5mKpbEgC5VPhfoAiVj8Vz8ySmoqYgTE8dR1yS",
		"180c1d7bbf7f2e11aa90d0f61bf49024370e01cd54f33f2d36bba0357c9c205f",
		"94b66a81e646927b3da74392306f789c5024734b4ce6351ad74c4c7d7351b3ad",
		"4a6f686e47616c74",
		Stagenet,
	},
}

func TestIntegratedAddress(t *testing.T) {
	for _, v := range integratedVectors {
		var pid [8]byte
		hex.Decode(pid[:], []byte(v.pid))
		got, err := IntegratedAddress(v.std, v.net, pid)
		if err != nil || got != v.integrated {
			t.Fatalf("%s: %q %v", v.name, got, err)
		}
		// Keys are at the expected position.
		raw, err := b58Decode(v.std)
		if err != nil || hex.EncodeToString(raw[1:33]) != v.spend || hex.EncodeToString(raw[33:65]) != v.view {
			t.Fatalf("%s: keys %x %v", v.name, raw, err)
		}
		raw, _ = b58Decode(got)
		if hex.EncodeToString(raw[65:73]) != v.pid {
			t.Fatalf("%s: payment id %x", v.name, raw[65:73])
		}
	}
}

func TestIntegratedAddressRejects(t *testing.T) {
	main, stage := integratedVectors[0], integratedVectors[1]
	var pid [8]byte
	for _, c := range []struct {
		name, addr string
		net        moneroNet
	}{
		{"wrong network", main.std, Stagenet},
		{"wrong network 2", stage.std, Mainnet},
		{"integrated instead of standard", main.integrated, Mainnet},
		{"subaddress", "84LooD7i35SFppgf4tQ453Vi3q5WexSUXaVgut69ro8MFnmHwuezAArEZTZyLr9fS6QotjqkSAxSF6d1aDgsPoX849izJ7m", Mainnet},
		{"stagenet subaddress", "7AeQwvrLtPeYoXVPRkEu8oEL7N9wnqHjYKwSvTf6YKbHgYmw6AJMsjggzVLo21egMK9qcoV1mxCTfP4FbaGb7JEMDfpLetk", Stagenet},
		{"checksum", "47ewoP19TN7JCEnFKUJHAYhGxkeTRH82sf36giEp9AcNfDBfkAtRLX7A6rZz18bbNHPNV7ex6WYbMN3aKisFRJZ8Ebsmgef", Mainnet},
		{"too short", main.std[:94], Mainnet},
		{"empty", "", Mainnet},
		{"garbage", "whatever", Mainnet},
	} {
		if got, err := IntegratedAddress(c.addr, c.net, pid); err == nil {
			t.Errorf("%s: accepted: %s", c.name, got)
		}
	}
}

func TestPaymentID(t *testing.T) {
	a, b := store.PaymentID("voucher-a"), store.PaymentID("voucher-b")
	if a != store.PaymentID("voucher-a") {
		t.Fatal("not deterministic")
	}
	if a == b || a == [8]byte{} {
		t.Fatalf("%x %x", a, b)
	}
	// The integrated address from the ID is valid and carries it.
	ia, err := IntegratedAddress(integratedVectors[0].std, Mainnet, a)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := b58Decode(ia)
	if !bytes.Equal(raw[65:73], a[:]) {
		t.Fatalf("%x", raw)
	}
}

// ---------- Fake monero-wallet-rpc ----------

func ctx5(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestWalletDigestNonceReuse(t *testing.T) {
	f, w := newFakeWallet(t)
	f.Height = 3195213
	for range 3 {
		h, err := w.Height(ctx5(t))
		if err != nil || h != 3195213 {
			t.Fatalf("%d %v", h, err)
		}
	}
	// One challenge, then the same nonce with nc 1, 2, 3.
	if f.Unauth != 1 || fmt.Sprint(f.NCSeen) != "[1 2 3]" {
		t.Fatalf("401: %d, nc: %v", f.Unauth, f.NCSeen)
	}
	if f.Algos[0] != "SHA-256" {
		t.Fatalf("algo %v", f.Algos)
	}

	// Nonce expired: stale=true, new challenge, nc starts at 1 again.
	f.Expire()
	if _, err := w.Height(ctx5(t)); err != nil {
		t.Fatal(err)
	}
	if f.Unauth != 2 || f.Stale != 1 || fmt.Sprint(f.NCSeen) != "[1 2 3 1]" {
		t.Fatalf("401: %d, stale: %d, nc: %v", f.Unauth, f.Stale, f.NCSeen)
	}
	if _, err := w.Height(ctx5(t)); err != nil || fmt.Sprint(f.NCSeen) != "[1 2 3 1 2]" {
		t.Fatalf("nc: %v %v", f.NCSeen, err)
	}
}

func TestWalletDigestMD5(t *testing.T) {
	f, w := newFakeWallet(t)
	f.MD5Only = true
	if _, err := w.Height(ctx5(t)); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(f.Algos) != "[MD5]" {
		t.Fatalf("algo %v", f.Algos)
	}
}

func TestWalletDigestWrongPassword(t *testing.T) {
	f, w := newFakeWallet(t)
	w.Pass = "wrong"
	_, err := w.Height(ctx5(t))
	if err == nil || !strings.Contains(err.Error(), "login rejected") {
		t.Fatalf("%v", err)
	}
	if f.Unauth != 2 || f.Calls["get_height"] != 0 {
		t.Fatalf("401: %d, calls: %v", f.Unauth, f.Calls)
	}
	// Without credentials: also rejected, only one request.
	f2, w2 := newFakeWallet(t)
	w2.User, w2.Pass = "", ""
	if _, err := w2.Height(ctx5(t)); err == nil || f2.Unauth != 1 {
		t.Fatalf("%v %d", err, f2.Unauth)
	}
}

func TestWalletOversizedResponse(t *testing.T) {
	old := walletMaxBody
	walletMaxBody = 4096
	t.Cleanup(func() { walletMaxBody = old })
	f, w := newFakeWallet(t)
	f.Huge = 4096
	if _, err := w.Height(ctx5(t)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("%v", err)
	}
	f.Huge = 2000
	if _, err := w.Height(ctx5(t)); err != nil {
		t.Fatal(err)
	}
}

func TestWalletRPCError(t *testing.T) {
	f, w := newFakeWallet(t)
	f.RPCErr = true
	if _, err := w.Payments(ctx5(t), 0); err == nil || !strings.Contains(err.Error(), "-13") {
		t.Fatalf("%v", err)
	}
}

func TestWalletContextTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(block) })
	w := &Wallet{URL: srv.URL, User: "mc", Pass: "x"}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := w.Height(ctx); err == nil {
		t.Fatal("no error")
	}
}

// Sample data in the format of the wallet RPC docs (get_bulk_payments, incoming_transfers).
const (
	txA  = "aa7f6d1e2e5aa7d4bb2c1a95d0b1dd40d9a54b6d0f3d0b0ad9a6b9c8e3e9f9a1"
	txB  = "bb5e6f3b3f3e2a8f6aa4b1a0c43fd0b4e8bd36b5b1a9bb9b31c8bf1b8b2c3d4e"
	txC  = "cc0fdd9d93ec9de34d9e1b6c1c6dd1b7b3e9f0aa3b0dcd1bba54a2a1e9f8d7c6"
	txD  = "dd2b9d6a76d39c9e8ffacd7bd3d6e6a6fb2c97dbd8b54d3a59bbf54f3c3a2b1a"
	txE  = "ee8c8d0bd6d5b0f6f6a1b9e4e9e9b4f3aa8c9b6ab99f5d3dbc0af6b5d7e7e3e2"
	txF  = "ff9a4d2b6b9d8e4e1f0bb9cc1d2e3f405162738495a6b7c8d9eafb0c1d2e3f40"
	txG  = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"
	txH  = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809"
	keyA = "7a3aa8b6e3c44e7bc0e2c1e49fc8d8f8e7e1c5a7de6b2f6a4c1b6e2c9d0f1a2b"
	keyB = "8b4bb9c7f4d55f8cd1f3d2f50ad9e9f9f8f2d6b8ef7c3a7b5d2c7f3dae1a2b3c"
	keyC = "9c5cc0d8a5e66a9de2a4e3a61bea0a0a09a3e7c9fa8d4b8c6e3d8a4ebf2b3c4d"
	keyD = "ad6dd1e9b6f77bae0f3b5f4b72cfb1b1b1ab4f8da0b9e5c9d7f4e9b5fca3c4d5"
	pidX = "4279257e0a20608e"
)

func transferJSON(tx, key string, amount, height uint64) string {
	return fmt.Sprintf(`{"amount":%d,"block_height":%d,"frozen":false,"global_index":122405,"key_image":"","pubkey":"%s","spent":false,"subaddr_index":{"major":0,"minor":0},"tx_hash":"%s","unlocked":true}`,
		amount, height, key, tx)
}

func TestWalletPayments(t *testing.T) {
	f, w := newFakeWallet(t)
	long := pidX + strings.Repeat("0", 48)
	f.Payments = "[" + strings.Join([]string{
		testutil.BulkJSON(long, txA, 5000000000000, 3195100, 0, 0),                                // valid, 32-byte form
		testutil.BulkJSON(pidX, strings.ToUpper(txB), 1200000000000, 3195101, 0, 0),               // valid, 8-byte form, uppercase hash
		testutil.BulkJSON(long, txC, 7000000000000, 3195102, 3195200, 0),                          // unlock time
		testutil.BulkJSON(pidX+strings.Repeat("0", 47)+"1", txD, 1, 3195103, 0, 0),                // long ID
		testutil.BulkJSON(strings.Repeat("0", 64), txE, 1, 3195104, 0, 0),                         // no ID
		testutil.BulkJSON("4279257e0a20608", txF, 1, 3195105, 0, 0),                               // 15 characters
		testutil.BulkJSON("4279257e0a20608g", txG, 1, 3195106, 0, 0),                              // not hex
		testutil.BulkJSON(long, txH, 1, 3195107, 0, 1),                                            // subaddress
		testutil.BulkJSON(long, "abc", 1, 3195108, 0, 0),                                          // broken hash
		testutil.BulkJSON(long, strings.Replace(txA, "a", "b", 1), 18446744073709551615, 0, 0, 0), // height 0
	}, ",") + "]"
	f.Trans = "[" + strings.Join([]string{
		transferJSON(txA, keyA, 5000000000000, 3195100),
		transferJSON(txB, keyB, 1000000000000, 3195101), // two outputs in txB
		transferJSON(txB, keyC, 200000000000, 3195101),
		transferJSON(txC, keyD, 6999999999999, 3195102),
	}, ",") + "]"

	ps, err := w.Payments(ctx5(t), 3195000)
	if err != nil {
		t.Fatal(err)
	}
	var pid [8]byte
	hex.Decode(pid[:], []byte(pidX))
	want := []Payment{
		{PaymentID: pid, TxHash: txA, Amount: 5000000000000, Height: 3195100, OutKey: keyA},
		{PaymentID: pid, TxHash: txB, Amount: 1200000000000, Height: 3195101, OutKey: keyB + "," + keyC},
	}
	if fmt.Sprint(ps) != fmt.Sprint(want) {
		t.Fatalf("\n got %v\nwant %v", ps, want)
	}

	var bp struct {
		PaymentIDs     []string `json:"payment_ids"`
		MinBlockHeight *uint64  `json:"min_block_height"`
	}
	json.Unmarshal(f.Params["get_bulk_payments"], &bp)
	if bp.PaymentIDs == nil || len(bp.PaymentIDs) != 0 || bp.MinBlockHeight == nil || *bp.MinBlockHeight != 3195000 {
		t.Fatalf("parameter %s", f.Params["get_bulk_payments"])
	}
	if !strings.Contains(string(f.Params["incoming_transfers"]), `"transfer_type":"all"`) {
		t.Fatalf("parameter %s", f.Params["incoming_transfers"])
	}

	// Without outputs (field missing) OutKey stays empty, payments remain.
	f.Trans = ""
	ps, err = w.Payments(ctx5(t), 3195000)
	if err != nil || len(ps) != 2 || ps[0].OutKey != "" || ps[1].OutKey != "" {
		t.Fatalf("%v %v", ps, err)
	}
	// Sum of outputs does not match: no OutKey.
	f.Trans = "[" + transferJSON(txA, keyA, 4999999999999, 3195100) + "]"
	ps, err = w.Payments(ctx5(t), 3195000)
	if err != nil || ps[0].OutKey != "" {
		t.Fatalf("%v %v", ps, err)
	}
}

// ---------- Reconciliation ----------

func pay(tx string, amount, height uint64, key string) Payment {
	var pid [8]byte
	hex.Decode(pid[:], []byte(pidX))
	return Payment{PaymentID: pid, TxHash: tx, Amount: amount, Height: height, OutKey: key}
}

func TestAgreedDisagreement(t *testing.T) {
	a := []Payment{
		pay(txA, 100, 1000, keyA),
		pay(txB, 100, 1000, ""),
		pay(txC, 100, 1000, ""),
		pay(txD, 100, 1000, keyD),
		pay(txE, 100, 1000, keyB),
		pay(txF, 100, 1000, ""),
	}
	otherPid := pay(txF, 100, 1000, "")
	otherPid.PaymentID[0] ^= 1
	b := []Payment{
		pay(txA, 100, 1000, keyA), // same
		pay(txB, 101, 1000, ""),   // different amount
		pay(txC, 100, 1001, ""),   // different height
		// txD missing
		pay(txE, 100, 1000, keyC), // different output key
		otherPid,                  // different payment ID
	}
	got := agreed(a, b, 2000, 2000, 10)
	if len(got) != 1 || got[0].TxHash != txA {
		t.Fatalf("%v", got)
	}
	// Symmetric.
	if got := agreed(b, a, 2000, 2000, 10); len(got) != 1 || got[0].TxHash != txA {
		t.Fatalf("%v", got)
	}
	// OutKey on one side only: counts, the key is taken over.
	got = agreed([]Payment{pay(txA, 1, 1000, "")}, []Payment{pay(txA, 1, 1000, keyA)}, 2000, 2000, 10)
	if len(got) != 1 || got[0].OutKey != keyA {
		t.Fatalf("%v", got)
	}
	// Duplicate entry in one wallet: dropped.
	got = agreed([]Payment{pay(txA, 1, 1000, ""), pay(txA, 1, 1000, "")}, []Payment{pay(txA, 1, 1000, "")}, 2000, 2000, 10)
	if len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestAgreedConfirmations(t *testing.T) {
	p := []Payment{pay(txA, 1, 1000, "")}
	// get_height = top block + 1: block 1000 at height 1010 has 10 confirmations.
	if got := agreed(p, p, 1010, 1011, 10); len(got) != 1 {
		t.Fatalf("10 confirmations: %v", got)
	}
	// The lower height counts: 1009 → 9.
	if got := agreed(p, p, 1011, 1009, 10); len(got) != 0 {
		t.Fatalf("9 confirmations: %v", got)
	}
	if got := agreed(p, p, 1000, 1000, 0); len(got) != 0 {
		t.Fatalf("height = block: %v", got)
	}
	if got := agreed(p, p, 900, 2000, 0); len(got) != 0 {
		t.Fatalf("wallet behind the block: %v", got)
	}
	z := []Payment{pay(txA, 1, 0, "")}
	if got := agreed(z, z, 2000, 2000, 0); len(got) != 0 {
		t.Fatalf("height 0: %v", got)
	}
}

func TestAgreedDuplicateOutKey(t *testing.T) {
	// Two transactions with the same output key (burning bug): only the earlier one counts.
	a := []Payment{
		pay(txB, 500, 1001, keyA),
		pay(txA, 500, 1000, keyA),
		pay(txC, 300, 1002, keyB+","+keyA), // shares a key
		pay(txD, 200, 1003, keyC+","+keyD),
	}
	got := agreed(a, a, 2000, 2000, 10)
	if len(got) != 2 || got[0].TxHash != txA || got[1].TxHash != txD {
		t.Fatalf("%v", got)
	}
	sum, first := paidFor(got, a[0].PaymentID)
	if sum != 700 || first != 1000 {
		t.Fatalf("%d %d", sum, first)
	}
}

func TestPaidFor(t *testing.T) {
	ps := []Payment{pay(txB, 7, 1005, ""), pay(txA, 5, 1002, ""), pay(txC, 1<<63, 1009, ""), pay(txD, 1<<63, 1010, "")}
	other := pay(txE, 99, 900, "")
	other.PaymentID = store.PaymentID("x")
	ps = append(ps, other)
	if sum, first := paidFor(ps[:2], ps[0].PaymentID); sum != 12 || first != 1002 {
		t.Fatalf("%d %d", sum, first)
	}
	if sum, _ := paidFor(ps, ps[0].PaymentID); sum != ^uint64(0) {
		t.Fatalf("overflow: %d", sum)
	}
	if sum, first := paidFor(ps, store.PaymentID("y")); sum != 0 || first != 0 {
		t.Fatalf("%d %d", sum, first)
	}
}

// Two wallets, Payments → agreed → paidFor.
func TestMoneroTwoWallets(t *testing.T) {
	fa, wa := newFakeWallet(t)
	fb, wb := newFakeWallet(t)
	pid := store.PaymentID("MC-VOUCHER-1")
	long := hex.EncodeToString(pid[:]) + strings.Repeat("0", 48)
	fa.Height, fb.Height = 3195112, 3195115
	fa.Payments = "[" + testutil.BulkJSON(long, txA, 5000000000000, 3195100, 0, 0) + "," + testutil.BulkJSON(long, txB, 1, 3195103, 0, 0) + "]"
	fb.Payments = "[" + testutil.BulkJSON(long, txA, 5000000000000, 3195100, 0, 0) + "," + testutil.BulkJSON(long, txB, 1, 3195103, 0, 0) + "]"
	fa.Trans = "[" + transferJSON(txA, keyA, 5000000000000, 3195100) + "]"
	fb.Trans = fa.Trans
	ctx := ctx5(t)
	ha, err := wa.Height(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := wb.Height(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := wa.Payments(ctx, 3195000)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := wb.Payments(ctx, 3195000)
	if err != nil {
		t.Fatal(err)
	}
	// txB has only 9 confirmations (3195112 - 3195103).
	sum, first := paidFor(agreed(pa, pb, ha, hb, 10), pid)
	if sum != 5000000000000 || first != 3195100 {
		t.Fatalf("%d %d", sum, first)
	}
}

// If a wallet lags (its node is down), the answer is "not ready yet", never "not paid".
func TestCheckWalletBehind(t *testing.T) {
	fa, wa := newFakeWallet(t)
	fb, wb := newFakeWallet(t)
	v := "g20-" + limits.RandB32(16)
	pid := store.PaymentID(v)
	fa.Height, fb.Height = 1000, 1000-maxLag-1
	fa.Payments = "[" + testutil.BulkJSON(hex.EncodeToString(pid[:]), txA, 15_000_000_000, 990, 0, 0) + "]"
	p := &Pay{Wallets: [2]*Wallet{wa, wb}}
	if _, _, err := p.Check(ctx5(t), v, time.Now()); err != errNotReady {
		t.Fatalf("%v, want errNotReady", err)
	}
}

// Many concurrent redemptions of made-up vouchers query the wallets only once.
func TestCheckSharesWalletRound(t *testing.T) {
	fa, wa := newFakeWallet(t)
	fb, wb := newFakeWallet(t)
	fa.Height, fb.Height = 1000, 1000
	p := &Pay{Wallets: [2]*Wallet{wa, wb}}
	ctx := ctx5(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, _, err := p.Check(ctx, "g20-"+limits.RandB32(16), time.Now()); err != errNotPaid {
				t.Errorf("%v, want errNotPaid", err)
			}
		})
	}
	wg.Wait()
	if _, _, err := p.Check(ctx, "g20-"+limits.RandB32(16), time.Now()); err != errNotPaid {
		t.Fatalf("%v, want errNotPaid", err)
	}
	for i, f := range []*testutil.FakeWallet{fa, fb} {
		f.Mu.Lock()
		for _, m := range []string{"get_height", "get_bulk_payments", "incoming_transfers"} {
			if f.Calls[m] != 1 {
				t.Errorf("wallet %d: %s %d times, want once", i, m, f.Calls[m])
			}
		}
		f.Mu.Unlock()
	}
}

// The wizard display also says "not ready" instead of "no payment yet" when a wallet lags.
func TestProgressWalletBehind(t *testing.T) {
	fa, wa := newFakeWallet(t)
	fb, wb := newFakeWallet(t)
	v := "g20-" + limits.RandB32(16)
	pid := store.PaymentID(v)
	fa.Height, fb.Height = 1000, 1000-maxLag-1
	fa.Payments = "[" + testutil.BulkJSON(hex.EncodeToString(pid[:]), txA, 15_000_000_000, 990, 0, 0) + "]"
	p := &Pay{Wallets: [2]*Wallet{wa, wb}}
	if _, err := p.Progress(ctx5(t), v); err != errNotReady {
		t.Fatalf("%v, want errNotReady", err)
	}
}

func TestProgressAndCheckConfirmationSplit(t *testing.T) {
	fa, wa := newFakeWallet(t)
	fb, wb := newFakeWallet(t)
	const price uint64 = 15_000_000_000

	vPending := "g20-" + limits.RandB32(16)
	vReady := "g20-" + limits.RandB32(16)
	pidPending := store.PaymentID(vPending)
	pidReady := store.PaymentID(vReady)

	fa.Height, fb.Height = 1000, 1000
	// txA at 997 (3 confs = MinConf, keyA), txB at 999 (1 conf, keyB), txC at 999 (1 conf, duplicate keyA).
	bulk := "[" + strings.Join([]string{
		testutil.BulkJSON(hex.EncodeToString(pidReady[:]), txA, price, 997, 0, 0),
		testutil.BulkJSON(hex.EncodeToString(pidPending[:]), txB, price, 999, 0, 0),
		testutil.BulkJSON(hex.EncodeToString(pidPending[:]), txC, price, 998, 0, 0),
	}, ",") + "]"
	trans := "[" + strings.Join([]string{
		transferJSON(txA, keyA, price, 997),
		transferJSON(txB, keyB, price, 999),
		transferJSON(txC, keyA, price, 998), // shares OutKey with earlier txA -> must be dropped
	}, ",") + "]"
	fa.Payments, fb.Payments = bulk, bulk
	fa.Trans, fb.Trans = trans, trans

	p := &Pay{
		Prices:  Prices{Now: map[uint32]uint64{20: price}},
		Wallets: [2]*Wallet{wa, wb},
	}
	ctx := ctx5(t)
	now := time.Now()

	// vReady has 3 confs: Check succeeds and Progress reports 3.
	if pkg, sum, err := p.Check(ctx, vReady, now); err != nil || pkg != 20 || sum != price {
		t.Fatalf("Check(ready): pkg=%d sum=%d err=%v", pkg, sum, err)
	}
	if conf, err := p.Progress(ctx, vReady); err != nil || conf != 3 {
		t.Fatalf("Progress(ready): conf=%d err=%v", conf, err)
	}
	// vPending has only 1 conf (txB at 999; txC at 998 is dropped by OutKey dedup): Check returns errNotPaid, Progress returns 1.
	if _, _, err := p.Check(ctx, vPending, now); err != errNotPaid {
		t.Fatalf("Check(pending): got %v, want errNotPaid", err)
	}
	if conf, err := p.Progress(ctx, vPending); err != nil || conf != 1 {
		t.Fatalf("Progress(pending): conf=%d err=%v", conf, err)
	}
}

var hex32Sink string

func TestHex32(t *testing.T) {
	if got, ok := hex32(txA); !ok || got != txA {
		t.Fatalf("lowercase: got %q, %v", got, ok)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		var ok bool
		hex32Sink, ok = hex32(txA)
		if !ok {
			t.Fatal("expected valid hex32")
		}
	}); allocs != 0 {
		t.Fatalf("lowercase hex32 allocated %.1f times, want 0", allocs)
	}

	upper := strings.ToUpper(txA)
	if got, ok := hex32(upper); !ok || got != txA {
		t.Fatalf("uppercase: got %q, %v", got, ok)
	}
	mixed := upper[:32] + txA[32:]
	if got, ok := hex32(mixed); !ok || got != txA {
		t.Fatalf("mixed: got %q, %v", got, ok)
	}

	for _, bad := range []string{
		"",
		txA[:63],
		txA + "0",
		"/" + txA[1:],
		":" + txA[1:],
		"@" + txA[1:],
		"G" + txA[1:],
		"`" + txA[1:],
		"g" + txA[1:],
		txA[:63] + " ",
	} {
		if got, ok := hex32(bad); ok || got != "" {
			t.Errorf("hex32(%q) = %q, %v; want invalid", bad, got, ok)
		}
	}
}

func TestWalletCallEdgeCases(t *testing.T) {
	var mu sync.Mutex
	status := http.StatusOK
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st, b := status, body
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		io.WriteString(w, b)
	}))
	t.Cleanup(srv.Close)
	w := &Wallet{URL: srv.URL, HTTP: srv.Client()}
	ctx := ctx5(t)

	set := func(st int, b string) {
		mu.Lock()
		status, body = st, b
		mu.Unlock()
	}

	for _, tc := range []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"missing result", http.StatusOK, `{"id":"0","jsonrpc":"2.0"}`, "result missing"},
		{"null result", http.StatusOK, `{"id":"0","jsonrpc":"2.0","result":null}`, "result missing"},
		{"top-level null", http.StatusOK, `null`, "result missing"},
		{"rpc error", http.StatusOK, `{"id":"0","jsonrpc":"2.0","error":{"code":-13,"message":"No wallet file"}}`, "error -13: No wallet file"},
		{"rpc error with null result before", http.StatusOK, `{"id":"0","jsonrpc":"2.0","result":null,"error":{"code":-13,"message":"No wallet file"}}`, "error -13: No wallet file"},
		{"rpc error with null result after", http.StatusOK, `{"id":"0","jsonrpc":"2.0","error":{"code":-13,"message":"No wallet file"},"result":null}`, "error -13: No wallet file"},
		{"trailing garbage", http.StatusOK, `{"id":"0","jsonrpc":"2.0","result":{"height":1}} trailing`, "wallet rpc get_height:"},
		{"http 500", http.StatusInternalServerError, `error`, "http 500"},
	} {
		set(tc.status, tc.body)
		var out struct {
			Height *uint64 `json:"height"`
		}
		err := w.call(ctx, "get_height", struct{}{}, &out)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: got %v, want substring %q", tc.name, err, tc.wantErr)
		}
	}

	// Null error with valid result succeeds.
	set(http.StatusOK, `{"id":"0","jsonrpc":"2.0","error":null,"result":{"height":42}}`)
	var out struct {
		Height *uint64 `json:"height"`
	}
	if err := w.call(ctx, "get_height", struct{}{}, &out); err != nil || out.Height == nil || *out.Height != 42 {
		t.Fatalf("null error + valid result: out=%+v err=%v", out, err)
	}

	// Exact walletMaxBody boundary: equal succeeds, +1 fails.
	oldMax := walletMaxBody
	t.Cleanup(func() { walletMaxBody = oldMax })
	exact := `{"id":"0","jsonrpc":"2.0","result":{"height":7}}`
	walletMaxBody = int64(len(exact))
	set(http.StatusOK, exact)
	out.Height = nil
	if err := w.call(ctx, "get_height", struct{}{}, &out); err != nil || out.Height == nil || *out.Height != 7 {
		t.Fatalf("exact max body: out=%+v err=%v", out, err)
	}
	set(http.StatusOK, exact+" ")
	if err := w.call(ctx, "get_height", struct{}{}, &out); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("max body + 1: got %v, want too large", err)
	}
}

func TestWalletPaymentsHistoricalAndEdgeCases(t *testing.T) {
	f, w := newFakeWallet(t)
	long := pidX + strings.Repeat("0", 48)
	f.Payments = "[" + strings.Join([]string{
		testutil.BulkJSON(long, txA, 500, 1000, 0, 0),
		testutil.BulkJSON(long, txB, 300, 1001, 0, 0),
		testutil.BulkJSON(long, txC, 400, 1002, 0, 0),
		testutil.BulkJSON(long, txD, 200, 1003, 0, 0),
		testutil.BulkJSON(long, txE, 100, 1004, 0, 0),
		testutil.BulkJSON(long, txF, 600, 1005, 0, 0),
	}, ",") + "]"

	trans := make([]string, 0, 210)
	for i := range 200 {
		trans = append(trans, transferJSON(fmt.Sprintf("9%063x", i+1), fmt.Sprintf("8%063x", i+1), 999, uint64(500+i)))
	}
	// txA: uppercase tx_hash and pubkey in incoming_transfers must match and lowercase.
	trans = append(trans, transferJSON(strings.ToUpper(txA), strings.ToUpper(keyA), 500, 1000))
	// txB: two outputs out of key order must sort to keyB,keyC.
	trans = append(trans,
		transferJSON(txB, keyC, 100, 1001),
		transferJSON(txB, keyB, 200, 1001),
	)
	// txC: mismatched block_height across outputs -> empty OutKey.
	trans = append(trans,
		transferJSON(txC, keyA, 200, 1002),
		transferJSON(txC, keyB, 200, 1009),
	)
	// txD: one invalid pubkey -> empty OutKey.
	trans = append(trans,
		transferJSON(txD, keyA, 100, 1003),
		transferJSON(txD, "zz", 100, 1003),
	)
	// txE: uint64 sum overflow -> empty OutKey.
	trans = append(trans,
		transferJSON(txE, keyA, ^uint64(0), 1004),
		transferJSON(txE, keyB, 101, 1004),
	)
	// txF: transfer on non-zero subaddress -> ignored, empty OutKey.
	trans = append(trans, fmt.Sprintf(`{"amount":600,"block_height":1005,"pubkey":"%s","subaddr_index":{"major":0,"minor":1},"tx_hash":"%s"}`, keyD, txF))
	f.Trans = "[" + strings.Join(trans, ",") + "]"

	ps, err := w.Payments(ctx5(t), 900)
	if err != nil {
		t.Fatal(err)
	}
	var pid [8]byte
	hex.Decode(pid[:], []byte(pidX))
	want := []Payment{
		{PaymentID: pid, TxHash: txA, Amount: 500, Height: 1000, OutKey: keyA},
		{PaymentID: pid, TxHash: txB, Amount: 300, Height: 1001, OutKey: keyB + "," + keyC},
		{PaymentID: pid, TxHash: txC, Amount: 400, Height: 1002, OutKey: ""},
		{PaymentID: pid, TxHash: txD, Amount: 200, Height: 1003, OutKey: ""},
		{PaymentID: pid, TxHash: txE, Amount: 100, Height: 1004, OutKey: ""},
		{PaymentID: pid, TxHash: txF, Amount: 600, Height: 1005, OutKey: ""},
	}
	if fmt.Sprint(ps) != fmt.Sprint(want) {
		t.Fatalf("\n got %v\nwant %v", ps, want)
	}

	// Empty bulk.Payments must still call incoming_transfers.
	f.Payments = "[]"
	f.Mu.Lock()
	before := f.Calls["incoming_transfers"]
	f.Mu.Unlock()
	ps, err = w.Payments(ctx5(t), 900)
	if err != nil || len(ps) != 0 {
		t.Fatalf("empty bulk: ps=%v err=%v", ps, err)
	}
	f.Mu.Lock()
	after := f.Calls["incoming_transfers"]
	f.Mu.Unlock()
	if after != before+1 {
		t.Fatalf("incoming_transfers calls: got %d, want %d", after, before+1)
	}
}

func TestPayCheckParallelCancelAndRace(t *testing.T) {
	v := "g20-" + limits.RandB32(16)
	vpid := store.PaymentID(v)
	pidHex := hex.EncodeToString(vpid[:])
	const price uint64 = 15_000_000_000

	// Phase 1: failure in wallet 0 during get_height cancels slow wallet 1 (and proves parallel start).
	t.Run("height_cancel", func(t *testing.T) {
		started := make(chan struct{})
		canceled := make(chan struct{}, 1)
		stop := make(chan struct{})
		srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			select {
			case <-started:
			case <-r.Context().Done():
				return
			case <-stop:
				return
			}
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			close(started)
			select {
			case <-r.Context().Done():
				select {
				case canceled <- struct{}{}:
				default:
				}
			case <-stop:
			}
		}))
		t.Cleanup(srvA.Close)
		t.Cleanup(srvB.Close)
		t.Cleanup(func() { close(stop) })

		p := &Pay{
			Prices:  Prices{Now: map[uint32]uint64{20: price}},
			Wallets: [2]*Wallet{{URL: srvA.URL, HTTP: srvA.Client()}, {URL: srvB.URL, HTTP: srvB.Client()}},
		}
		start := time.Now()
		if _, _, err := p.Check(ctx5(t), v, time.Now()); err != errNotReady {
			t.Fatalf("got %v, want errNotReady", err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("Check took %v, expected fast cancellation", d)
		}
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("sibling wallet request was not canceled")
		}
	})

	// Phase 2: failure in Payments cancels sibling, failed view is not reused, then concurrent checks pass -race.
	t.Run("payments_cancel_and_concurrent_cache", func(t *testing.T) {
		var mu sync.Mutex
		failPayments := true
		started := make(chan struct{})
		canceled := make(chan struct{}, 1)
		stop := make(chan struct{})

		payBody := fmt.Sprintf(`{"id":"0","jsonrpc":"2.0","result":{"payments":[%s]}}`, testutil.BulkJSON(pidHex, txA, price, 990, 0, 0))
		transBody := fmt.Sprintf(`{"id":"0","jsonrpc":"2.0","result":{"transfers":[%s]}}`, transferJSON(txA, keyA, price, 990))
		heightBody := `{"id":"0","jsonrpc":"2.0","result":{"height":1000}}`

		handler := func(isA bool) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Method string `json:"method"`
				}
				json.NewDecoder(r.Body).Decode(&req)
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/json")
				if req.Method == "get_height" {
					io.WriteString(w, heightBody)
					return
				}
				mu.Lock()
				failing := failPayments
				mu.Unlock()
				if failing {
					if isA {
						select {
						case <-started:
						case <-r.Context().Done():
							return
						case <-stop:
							return
						}
						http.Error(w, "boom", http.StatusInternalServerError)
						return
					}
					close(started)
					select {
					case <-r.Context().Done():
						select {
						case canceled <- struct{}{}:
						default:
						}
					case <-stop:
					}
					return
				}
				if req.Method == "get_bulk_payments" {
					io.WriteString(w, payBody)
					return
				}
				io.WriteString(w, transBody)
			}
		}
		srvA := httptest.NewServer(handler(true))
		srvB := httptest.NewServer(handler(false))
		t.Cleanup(srvA.Close)
		t.Cleanup(srvB.Close)
		t.Cleanup(func() { close(stop) })

		p := &Pay{
			Prices:  Prices{Now: map[uint32]uint64{20: price}},
			Wallets: [2]*Wallet{{URL: srvA.URL, HTTP: srvA.Client()}, {URL: srvB.URL, HTTP: srvB.Client()}},
		}
		ctx := ctx5(t)
		if _, _, err := p.Check(ctx, v, time.Now()); err != errNotReady {
			t.Fatalf("failing Check: got %v, want errNotReady", err)
		}
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("sibling wallet Payments request was not canceled")
		}

		// Recover wallets: failed view must not be reused.
		mu.Lock()
		failPayments = false
		mu.Unlock()

		var wg sync.WaitGroup
		now := time.Now()
		for i := range 32 {
			wg.Go(func() {
				if i%2 == 0 {
					pkg, sum, err := p.Check(ctx, v, now)
					if err != nil || pkg != 20 || sum != price {
						t.Errorf("paid Check: pkg=%d sum=%d err=%v", pkg, sum, err)
					}
				} else {
					if _, _, err := p.Check(ctx, "g20-"+limits.RandB32(16), now); err != errNotPaid {
						t.Errorf("unpaid Check: got %v, want errNotPaid", err)
					}
				}
			})
		}
		wg.Wait()
	})
}

// ---------- Benchmarks ----------

func newBenchWallet(b *testing.B, nHist, nRecent int, delay time.Duration) (*Wallet, string, uint64) {
	b.Helper()
	const height uint64 = 3200000
	const price uint64 = 15_000_000_000

	voucher := "g20-" + store.B32.EncodeToString(make([]byte, 16))
	vpid := store.PaymentID(voucher)
	targetPID := hex.EncodeToString(vpid[:]) + strings.Repeat("0", 48)

	var payBuf, transBuf strings.Builder
	payBuf.WriteString(`{"id":"0","jsonrpc":"2.0","result":{"payments":[`)
	transBuf.WriteString(`{"id":"0","jsonrpc":"2.0","result":{"transfers":[`)

	for i := range nHist {
		if i > 0 {
			transBuf.WriteByte(',')
		}
		tx := fmt.Sprintf("1%063x", i+1)
		key := fmt.Sprintf("2%063x", i+1)
		transBuf.WriteString(transferJSON(tx, key, price, 3000000+uint64(i)))
	}
	for i := range nRecent {
		if i > 0 {
			payBuf.WriteByte(',')
		}
		if nHist > 0 || i > 0 {
			transBuf.WriteByte(',')
		}
		tx := fmt.Sprintf("a%063x", i+1)
		key := fmt.Sprintf("b%063x", i+1)
		pid := fmt.Sprintf("%016x", i+1) + strings.Repeat("0", 48)
		if i == nRecent-1 {
			pid = targetPID
		}
		h := height - uint64(MinConf) - uint64(i)
		payBuf.WriteString(testutil.BulkJSON(pid, tx, price, h, 0, 0))
		transBuf.WriteString(transferJSON(tx, key, price, h))
	}
	payBuf.WriteString(`]}}`)
	transBuf.WriteString(`]}}`)

	heightResp := fmt.Appendf(nil, `{"id":"0","jsonrpc":"2.0","result":{"height":%d}}`, height)
	payResp := []byte(payBuf.String())
	transResp := []byte(transBuf.String())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if delay > 0 {
			t := time.NewTimer(delay)
			select {
			case <-t.C:
			case <-r.Context().Done():
				t.Stop()
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "get_height":
			w.Write(heightResp)
		case "get_bulk_payments":
			w.Write(payResp)
		case "incoming_transfers":
			w.Write(transResp)
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	}))
	b.Cleanup(srv.Close)
	return &Wallet{URL: srv.URL, HTTP: srv.Client()}, voucher, price
}

func benchmarkWalletPayments(b *testing.B, nHist, nRecent int) {
	w, _, _ := newBenchWallet(b, nHist, nRecent, 0)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ps, err := w.Payments(ctx, 3100000)
		if err != nil || len(ps) != nRecent {
			b.Fatalf("Payments: len=%d err=%v", len(ps), err)
		}
	}
}

func BenchmarkWalletPayments100(b *testing.B) {
	benchmarkWalletPayments(b, 100, 20)
}

func BenchmarkWalletPayments5000(b *testing.B) {
	benchmarkWalletPayments(b, 5000, 20)
}

func BenchmarkPayCheckCold2Wallets1000(b *testing.B) {
	wa, voucher, price := newBenchWallet(b, 1000, 20, 2*time.Millisecond)
	wb, _, _ := newBenchWallet(b, 1000, 20, 2*time.Millisecond)
	prices := Prices{Now: map[uint32]uint64{20: price}}
	ctx := context.Background()
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		p := &Pay{Prices: prices, Wallets: [2]*Wallet{wa, wb}}
		pkg, sum, err := p.Check(ctx, voucher, now)
		if err != nil || pkg != 20 || sum != price {
			b.Fatalf("Check: pkg=%d sum=%d err=%v", pkg, sum, err)
		}
	}
}

func BenchmarkPayCheckCached1000(b *testing.B) {
	wa, voucher, price := newBenchWallet(b, 1000, 200, 0)
	wb, _, _ := newBenchWallet(b, 1000, 200, 0)
	p := &Pay{Prices: Prices{Now: map[uint32]uint64{20: price}}, Wallets: [2]*Wallet{wa, wb}}
	ctx := context.Background()
	now := time.Now()
	if pkg, sum, err := p.Check(ctx, voucher, now); err != nil || pkg != 20 || sum != price {
		b.Fatalf("warmup Check: pkg=%d sum=%d err=%v", pkg, sum, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		pkg, sum, err := p.Check(ctx, voucher, now)
		if err != nil || pkg != 20 || sum != price {
			b.Fatalf("Check: pkg=%d sum=%d err=%v", pkg, sum, err)
		}
	}
}

func BenchmarkPayProgressCached1000(b *testing.B) {
	wa, voucher, price := newBenchWallet(b, 1000, 200, 0)
	wb, _, _ := newBenchWallet(b, 1000, 200, 0)
	p := &Pay{Prices: Prices{Now: map[uint32]uint64{20: price}}, Wallets: [2]*Wallet{wa, wb}}
	ctx := context.Background()
	if conf, err := p.Progress(ctx, voucher); err != nil || conf < MinConf {
		b.Fatalf("warmup Progress: conf=%d err=%v", conf, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		conf, err := p.Progress(ctx, voucher)
		if err != nil || conf < MinConf {
			b.Fatalf("Progress: conf=%d err=%v", conf, err)
		}
	}
}

// testutil.NewFakeWallet starts a fake monero-wallet-rpc and returns it with a Wallet that talks to it.
func newFakeWallet(t *testing.T) (*testutil.FakeWallet, *Wallet) {
	f, url := testutil.NewFakeWallet(t)
	return f, &Wallet{URL: url, User: testutil.WalletUser, Pass: testutil.WalletPass}
}
