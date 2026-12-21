package pull

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/agecrypt"
	"github.com/DGTL-Solutions/mailcover/internal/testutil"
)

func TestPullExpiryAndSweep(t *testing.T) {
	db, _ := testutil.NewTestDB(t)
	b := &Boxes{Dir: t.TempDir(), DB: db, Quota: 3*4096 - 1} // "hello" uses 8 KiB, 4 KiB content 12 KiB
	k, box := testutil.PullKey(), "box1"
	now := time.Now()
	if err := b.Store(box, []byte("x"), now); err != ErrBoxExpired {
		t.Fatalf("without until: %v", err)
	}
	day := uint32(now.Unix() / 86400)
	b.Sync(box, [32]byte{}, day)
	if err := b.State(box, now); err != ErrBoxNoKey {
		t.Fatalf("without key: %v", err)
	}
	if err := b.Store(box, []byte("x"), now); err != ErrBoxNoKey {
		t.Fatalf("without key: %v", err)
	}
	b.Sync(box, k, day)
	if err := b.Store(box, []byte("hello"), now); err != nil {
		t.Fatal(err)
	}
	if _, n := b.Usage(box); n != 1 {
		t.Fatal(n)
	}
	// After the 72 h expire nothing is delivered any more, even before the cleanup
	n := 0
	b.Pull(box, now.Add(PullTTL+time.Minute), func(Entry, []byte) error { n++; return nil })
	if n != 0 {
		t.Fatal("old mail delivered")
	}
	b.Sweep(now.Add(PullTTL + time.Minute))
	if _, n := b.Usage(box); n != 0 {
		t.Fatal("not deleted after 72 h")
	}
	b.Sweep(now.AddDate(0, 0, pullGrace+2))
	if _, err := os.Stat(filepath.Join(b.Dir, db.BoxDir(box))); !os.IsNotExist(err) {
		t.Fatal("expired mailbox remains")
	}
	if err := b.Store(box, make([]byte, 4096), now); err != ErrBoxExpired {
		t.Fatal(err)
	}
	b.Sync(box, k, day+1)
	if err := b.Store(box, make([]byte, 4096), now); err != ErrBoxFull {
		t.Fatalf("quota: %v", err)
	}
	old := diskFree
	t.Cleanup(func() { diskFree = old })
	diskFree = func(string) (uint64, error) { return pullReserve / 4, nil }
	if err := b.Store(box, []byte("x"), now); err != ErrDiskFull {
		t.Fatalf("full disk: %v", err)
	}
}

// One fetch at a time per mailbox.
func TestPullBusy(t *testing.T) {
	db, _ := testutil.NewTestDB(t)
	b := &Boxes{Dir: t.TempDir(), DB: db}
	now := time.Now()
	b.Sync("b", testutil.PullKey(), uint32(now.Unix()/86400))
	b.Store("b", []byte("x"), now)
	err := b.Pull("b", now, func(Entry, []byte) error {
		return b.Pull("b", now, func(Entry, []byte) error { return nil })
	})
	if err != ErrBusy {
		t.Fatalf("second fetch: %v", err)
	}
	if err := b.Pull("b", now, func(Entry, []byte) error { return nil }); err != nil {
		t.Fatalf("afterwards: %v", err)
	}
	// A sweep during the fetch does not lock the mailbox forever afterwards
	b.Pull("b", now, func(Entry, []byte) error { b.Sweep(now); return nil })
	if err := b.Pull("b", now, func(Entry, []byte) error { return nil }); err != nil {
		t.Fatalf("after sweep during fetch: %v", err)
	}
	if used, total := b.state(db.BoxDir("b")).used, b.total; used != total || used == 0 {
		t.Fatalf("count after sweep: %d %d", used, total)
	}
}

// Whoever floods many mailboxes never takes the others' floor.
func TestPullFloorAndPool(t *testing.T) {
	const u = 8192
	db, _ := testutil.NewTestDB(t)
	now := time.Now()
	today := uint32(now.Unix() / 86400)
	ovh, _ := agecrypt.Encrypt(sshWire(testutil.PullKey()), nil)
	msg := func() []byte { return make([]byte, 1000-len(ovh)) } // ciphertext 1000 bytes, uses u = 8 KiB
	b := &Boxes{Dir: t.TempDir(), DB: db, Floor: u, Quota: 5 * u, Cap: 6 * u}
	A, B, C := "A", "B", "C"
	for _, k := range []string{A, B} {
		b.Sync(k, testutil.PullKey(), today)
	}
	if !b.CanSell(now) {
		t.Fatal("third slot should be free") // 3 floors = 3000 = Cap/2
	}
	b.Sync(C, testutil.PullKey(), today)
	if b.CanSell(now) {
		t.Fatal("fourth slot sold")
	}
	// A takes the whole remainder, B and C keep 1000 each
	for i := range 4 {
		if err := b.Store(A, msg(), now); err != nil {
			t.Fatalf("A %d: %v", i, err)
		}
	}
	if err := b.Store(A, msg(), now); err != ErrDiskFull {
		t.Fatalf("A beyond the remainder: %v", err)
	}
	if err := b.Store(B, msg(), now); err != nil {
		t.Fatalf("B within floor: %v", err)
	}
	if err := b.Store(B, msg(), now); err != ErrDiskFull {
		t.Fatalf("B above floor with full remainder: %v", err)
	}
	if err := b.Store(C, msg(), now); err != nil {
		t.Fatalf("C within floor: %v", err)
	}
	// Same state after restart
	b2 := &Boxes{Dir: b.Dir, DB: db, Floor: u, Quota: 5 * u, Cap: 6 * u}
	if err := b2.Store(A, msg(), now); err != ErrDiskFull {
		t.Fatalf("after restart: %v", err)
	}
	// A fetches, so there is room for B again
	var ids []string
	b2.Pull(A, now, func(e Entry, _ []byte) error { ids = append(ids, e.ID); return nil })
	if n := b2.Ack(A, ids); n != 4 {
		t.Fatal(n)
	}
	if err := b2.Store(B, msg(), now); err != nil {
		t.Fatalf("B after ack: %v", err)
	}
	// Expired mailboxes no longer reserve anything
	b2.Sync(C, testutil.PullKey(), today-1)
	if !b2.CanSell(now) {
		t.Fatal("C's space not freed")
	}
}

func TestPushRegistration(t *testing.T) {
	db, _ := testutil.NewTestDB(t)
	b := &Boxes{Dir: t.TempDir(), DB: db}
	k, box := testutil.PullKey(), "box1"
	now := time.Now()
	day := uint32(now.Unix() / 86400)
	dir := db.BoxDir(box)
	tok := []byte("0123456789abcdef0123456789abcdef")
	b.Sync(box, k, day)
	if err := b.SetPush(box, testutil.PullKey(), Push{Token: tok}); err != ErrBoxNoKey {
		t.Fatalf("other key: %v", err)
	}
	for _, bad := range [][]byte{nil, make([]byte, MaxPushToken+1)} {
		if b.SetPush(box, k, Push{Token: bad}) == nil {
			t.Fatalf("token of %d bytes accepted", len(bad))
		}
	}
	if err := b.SetPush(box, k, Push{Token: tok, Sandbox: true}); err != nil {
		t.Fatal(err)
	}
	if p, ok := b.PushFor(dir, now); !ok || string(p.Token) != string(tok) || !p.Sandbox {
		t.Fatalf("%+v %v", p, ok)
	}
	var got []string
	b.OnStore = func(d string) { got = append(got, d) }
	if err := b.Store(box, []byte("hello"), now); err != nil || len(got) != 1 || got[0] != dir {
		t.Fatalf("OnStore %v %v", got, err)
	}
	// The cleanup after 72 h leaves the registration alone
	b.Sync(box, k, day+10)
	b.Sweep(now.Add(PullTTL + time.Hour))
	if _, ok := b.PushFor(dir, now.Add(PullTTL+time.Hour)); !ok {
		t.Fatal("swept")
	}
	// Copied into another mailbox it does not open
	other := db.BoxDir("box2")
	b.Sync("box2", k, day)
	data, _ := os.ReadFile(filepath.Join(b.Dir, dir, pushFile))
	os.WriteFile(filepath.Join(b.Dir, other, pushFile), data, 0o600)
	if _, ok := b.PushFor(other, now); ok {
		t.Fatal("registration opened in another mailbox")
	}
	// Expired: silent
	if _, ok := b.PushFor(dir, now.AddDate(0, 0, 12)); ok {
		t.Fatal("push for an expired mailbox")
	}
	// Apple says gone: dropped, unless it was replaced
	b.DropPush(dir, []byte("other"))
	if _, ok := b.PushFor(dir, now); !ok {
		t.Fatal("dropped a replaced token")
	}
	b.DropPush(dir, tok)
	if _, ok := b.PushFor(dir, now); ok {
		t.Fatal("not dropped")
	}
	// A new key removes it
	b.SetPush(box, k, Push{Token: tok})
	b.Sync(box, testutil.PullKey(), day)
	if _, err := os.Stat(filepath.Join(b.Dir, dir, pushFile)); !os.IsNotExist(err) {
		t.Fatal("push file kept after a key change")
	}
	for _, bad := range []string{"../x", "", dir + "/..", "zz" + dir[2:]} {
		if _, ok := b.PushFor(bad, now); ok {
			t.Fatalf("dir %q", bad)
		}
	}
	if err := b.ClearPush(box); err != nil {
		t.Fatal(err)
	}
}
