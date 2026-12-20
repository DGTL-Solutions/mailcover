package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tokenAccount: an account with one SSH device and a confirmed address.
func tokenAccount(t *testing.T) (*DB, *Account, []byte) {
	t.Helper()
	db, _ := newTestDB(t)
	pub := testPub()
	a, err := db.Redeem(pub, "g20-token", 20, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddAddress(a.ID, "me@example.org"); err != nil {
		t.Fatal(err)
	}
	return db, a, pub
}

func tokenIndex(t *testing.T, db *DB, acct [32]byte) int {
	t.Helper()
	a, _ := db.Account(acct)
	for i := 1; i <= MaxDev; i++ {
		if a.IsToken(i) {
			return i
		}
	}
	t.Fatal("no token device")
	return 0
}

func TestTokenFlow(t *testing.T) {
	db, a, pub := tokenAccount(t)
	if _, err := db.NewToken(a.ID, a.Labels[0], "other@example.org"); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("token for an unconfirmed address: %v", err)
	}
	if _, err := db.NewToken([32]byte{1}, a.Labels[0], "me@example.org"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("token without account: %v", err)
	}
	tok, err := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "mct1_") || len(tok) != TokenLen || strings.Contains(tok, "me@example.org") {
		t.Fatalf("token %q", tok)
	}
	acct, addr, err := db.TokenAccount(tok)
	if err != nil || acct != a.ID || addr != "me@example.org" {
		t.Fatalf("open: %v %q", err, addr)
	}
	alias, err := db.NewForAccount(acct, addr)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := db.Lookup(alias); got != "me@example.org" {
		t.Fatalf("alias goes to %q", got)
	}
	// The token is a device of the account: second label, marked, the SSH key is not
	cur, _ := db.Account(a.ID)
	n := tokenIndex(t, db, a.ID)
	if n != 2 || cur.IsToken(1) || cur.Credits != 19 {
		t.Fatalf("devices: token at %d, %+v", n, cur)
	}
	// The SSH key still logs in as before; the token is no SSH key
	if s, _ := db.Whoami(pub); !s.Has || s.Acct != a.ID {
		t.Fatal("SSH device lost")
	}
	// A second process reads the mark from the file
	db2, err := OpenDB(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if _, addr, err := db2.TokenAccount(tok); err != nil || addr != "me@example.org" {
		t.Fatalf("second process: %v", err)
	}
}

func TestTokenRejects(t *testing.T) {
	db, a, _ := tokenAccount(t)
	tok, err := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(tok[5:])
	flip := func(i int) string {
		b := bytes.Clone(raw)
		b[i] ^= 1
		return "mct1_" + base64.RawURLEncoding.EncodeToString(b)
	}
	for name, bad := range map[string]string{
		"empty":        "",
		"prefix only":  "mct1_",
		"no prefix":    tok[5:],
		"other prefix": "mct2_" + tok[5:],
		"secret":       flip(0),
		"nonce":        flip(tokenSecret),
		"address":      flip(len(raw) - 1),
		"truncated":    tok[:len(tok)-4],
		"padding":      tok + "=",
		"too long":     tok + strings.Repeat("A", TokenLen),
		"one too long": tok + "A",
		"not base64":   "mct1_" + strings.Repeat("*", 100),
	} {
		if _, _, err := db.TokenAccount(bad); !errors.Is(err, ErrBadToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The sealed address is bound to its record: a token's tail under another token's secret fails
	tok2, _ := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	raw2, _ := base64.RawURLEncoding.DecodeString(tok2[5:])
	mixed := append(bytes.Clone(raw2[:tokenSecret]), raw[tokenSecret:]...)
	if _, _, err := db.TokenAccount("mct1_" + base64.RawURLEncoding.EncodeToString(mixed)); !errors.Is(err, ErrBadToken) {
		t.Fatalf("mixed token: %v", err)
	}
}

func TestTokenRevokeAndForget(t *testing.T) {
	db, a, pub := tokenAccount(t)
	tok, _ := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	n := tokenIndex(t, db, a.ID)
	used := db.count(areaAcct)

	// The last SSH key stays, even with a token next to it
	if err := db.Revoke(a.ID, 1); err == nil {
		t.Fatal("last SSH device revoked")
	}
	// A token cannot issue link codes
	cur, _ := db.Account(a.ID)
	if err := db.LinkKey(a.ID, cur.Labels[n-1], testPub()); err == nil {
		t.Fatal("token issued a link")
	}
	// Forget stops the token without revoking it
	if err := db.Forget(a.ID, "me@example.org"); err != nil {
		t.Fatal(err)
	}
	acct, addr, err := db.TokenAccount(tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.NewForAccount(acct, addr); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("forgotten address: %v", err)
	}
	// Revoke removes the token and its record at once
	if err := db.Revoke(a.ID, n); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.TokenAccount(tok); !errors.Is(err, ErrBadToken) {
		t.Fatalf("revoked token: %v", err)
	}
	if db.count(areaAcct) != used-1 {
		t.Fatal("token record not freed")
	}
	cur, _ = db.Account(a.ID)
	if cur.TokenSlot != 0 {
		t.Fatalf("token mark left: %b", cur.TokenSlot)
	}
	// The slot goes back to ordinary devices: a linked key there is no token
	if err := db.LinkKey(a.ID, cur.Labels[0], testPub()); err != nil {
		t.Fatal(err)
	}
	cur, _ = db.Account(a.ID)
	if cur.TokenSlot != 0 || cur.IsToken(n) {
		t.Fatal("linked key marked as token")
	}
	if s, _ := db.Whoami(pub); !s.Has {
		t.Fatal("SSH device lost")
	}
}

func TestTokenDeviceLimit(t *testing.T) {
	db, a, _ := tokenAccount(t)
	for range MaxDev - 1 {
		if _, err := db.NewToken(a.ID, a.Labels[0], "me@example.org"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.NewToken(a.ID, a.Labels[0], "me@example.org"); err == nil || !strings.Contains(err.Error(), "5 devices") {
		t.Fatalf("sixth device: %v", err)
	}
	// All four tokens can go, the SSH key stays
	cur, _ := db.Account(a.ID)
	for i := 2; i <= MaxDev; i++ {
		if !cur.IsToken(i) {
			t.Fatalf("device %d not a token", i)
		}
		if err := db.Revoke(a.ID, i); err != nil {
			t.Fatal(err)
		}
	}
}

// Neither the address nor the secret is on disk. The token record looks like any key record.
func TestTokenNothingOnDisk(t *testing.T) {
	db, a, _ := tokenAccount(t)
	tok, _ := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	raw, _ := base64.RawURLEncoding.DecodeString(tok[5:])
	b, err := os.ReadFile(filepath.Join(db.Dir, DBFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range [][]byte{[]byte("me@example.org"), raw[:tokenSecret], raw[tokenSecret:], []byte(tokenAlg)} {
		if bytes.Contains(b, s) {
			t.Fatalf("%q on disk", s)
		}
	}
	id, k := deriveKey(tokenPub(raw[:tokenSecret]))
	i, ok := db.find(areaAcct, id)
	if !ok {
		t.Fatal("no record")
	}
	p, ok := unseal(db.region(areaAcct, i), id, k)
	if !ok || p[0] != recKey || !bytes.Equal(p[1:33], a.ID[:]) {
		t.Fatal("token record is not a key record")
	}
}

// Records written before tokens existed end before the token byte: they read as no tokens.
func TestTokenOldAccountRecord(t *testing.T) {
	a := &Account{Credits: 3, KeySlot: 1, TokenSlot: 4}
	a.Labels[0], a.Labels[2] = [4]byte{1}, [4]byte{2}
	p := a.marshal()
	got, ok := unmarshalAcct(a.ID, p)
	if !ok || got.TokenSlot != 4 || !got.IsToken(3) || got.IsToken(1) {
		t.Fatalf("round trip: %+v", got)
	}
	old, ok := unmarshalAcct(a.ID, p[:len(p)-1])
	if !ok || old.TokenSlot != 0 || old.KeySlot != 1 {
		t.Fatalf("old record: %+v", old)
	}
	if len(p) > acctPt {
		t.Fatalf("account record %d bytes, room for %d", len(p), acctPt)
	}
}

// Every token has the same length, whatever the address: the holder does not learn its length either.
func TestTokenLength(t *testing.T) {
	db, a, _ := tokenAccount(t)
	long := strings.Repeat("x", 64) + "@" + strings.Repeat("y", 180) + ".example"
	if err := db.AddAddress(a.ID, long); err != nil {
		t.Fatal(err)
	}
	t1, _ := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	t2, err := db.NewToken(a.ID, a.Labels[0], long)
	if err != nil {
		t.Fatal(err)
	}
	if len(t1) != TokenLen || len(t2) != TokenLen {
		t.Fatalf("lengths %d %d, want %d", len(t1), len(t2), TokenLen)
	}
	if _, addr, err := db.TokenAccount(t2); err != nil || addr != long {
		t.Fatalf("long address: %v", err)
	}
}

func TestNewForToken(t *testing.T) {
	db, a, _ := tokenAccount(t)
	tok, _ := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	alias, acct, err := db.NewForToken(context.Background(), tok)
	if err != nil || acct != a.ID {
		t.Fatal(err)
	}
	if got, _ := db.Lookup(alias); got != "me@example.org" {
		t.Fatalf("alias goes to %q", got)
	}
	// The client gave up while Argon2id ran: nothing made, nothing spent
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := db.NewForToken(ctx, tok); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if cur, _ := db.Account(a.ID); cur.Credits != 19 {
		t.Fatalf("credits %d", cur.Credits)
	}
	// Revoked: refused, also by the check inside the transaction
	if err := db.Revoke(a.ID, tokenIndex(t, db, a.ID)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.NewForToken(context.Background(), tok); !errors.Is(err, ErrBadToken) {
		t.Fatalf("revoked: %v", err)
	}
}

func TestTokenIssuerRevoked(t *testing.T) {
	db, a, _ := tokenAccount(t)
	if err := db.LinkKey(a.ID, a.Labels[0], testPub()); err != nil {
		t.Fatal(err)
	}
	linked, _ := db.Account(a.ID)
	if err := db.Revoke(a.ID, 1); err != nil {
		t.Fatal(err)
	}
	// The SSH session still has the old label. Even a reused slot must not authorize it.
	if _, err := db.NewToken(a.ID, linked.Labels[1], "me@example.org"); err != nil {
		t.Fatal(err)
	}
	cur, _ := db.Account(a.ID)
	for _, issuer := range [][4]byte{a.Labels[0], cur.Labels[0]} {
		if tok, err := db.NewToken(a.ID, issuer, "me@example.org"); !errors.Is(err, ErrNoAccount) || tok != "" {
			t.Fatalf("invalid issuer accepted: %v", err)
		}
	}
	after, _ := db.Account(a.ID)
	if *after != *cur {
		t.Fatal("failed issuance changed account")
	}
}

func TestCancelWhileWaitingForFileLock(t *testing.T) {
	db, a, _ := tokenAccount(t)
	tok, err := db.NewToken(a.ID, a.Labels[0], "me@example.org")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	err = db.locked(func() error {
		go func() { _, _, e := db.NewForToken(ctx, tok); done <- e }()
		// tx takes the write lock after hashing, then waits for our file lock.
		end := time.Now().Add(15 * time.Second)
		for db.mu.TryRLock() {
			db.mu.RUnlock()
			if time.Now().After(end) {
				return errors.New("transaction did not start")
			}
			time.Sleep(time.Millisecond)
		}
		cancel()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled transaction: %v", err)
	}
	after, _ := db.Account(a.ID)
	if after.Credits != a.Credits || db.count(areaAlias) != 0 {
		t.Fatal("cancelled request spent credit or created alias")
	}
}
