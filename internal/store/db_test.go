package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func newTestDB(t *testing.T) (*DB, []byte) {
	t.Helper()
	dir := t.TempDir()
	key := testKey()
	if err := CreateDB(dir, key); err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, key
}

func testPub() []byte {
	p := make([]byte, 51)
	rand.Read(p)
	return p
}

func TestDBSizes(t *testing.T) {
	if recLen != 328 || acctLen != 192 || vouchLen != 80 {
		t.Fatal("record sizes")
	}
	if DB3Len > 48<<20 {
		t.Fatalf("file too large: %d", DB3Len)
	}
	t.Logf("mailcover.bin: %d bytes", DB3Len)
}

func TestDBAccountFlow(t *testing.T) {
	db, _ := newTestDB(t)
	now := time.Now()
	pub := testPub()

	if _, err := db.NewForAccount([32]byte{1}, "a@example.org"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("without account: %v", err)
	}
	a, err := db.Redeem(pub, "g20-test", 20, 1, now)
	if err != nil || a.Credits != 20 {
		t.Fatalf("redeem: %v %+v", err, a)
	}
	if _, err := db.Redeem(testPub(), "g20-test", 20, 1, now); !errors.Is(err, ErrUsed) {
		t.Fatalf("redeemed twice: %v", err)
	}
	s, err := db.Whoami(pub)
	if err != nil || !s.Has || s.Acct != a.ID {
		t.Fatalf("whoami: %v %+v", err, s)
	}
	if _, err := db.NewForAccount(s.Acct, "a@example.org"); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("unconfirmed: %v", err)
	}
	if err := db.AddAddress(s.Acct, "a@example.org"); err != nil {
		t.Fatal(err)
	}
	alias, err := db.NewForAccount(s.Acct, "a@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := db.Lookup(alias); !ok || got != "a@example.org" {
		t.Fatalf("lookup: %q %v", got, ok)
	}
	acc, _ := db.Account(s.Acct)
	if acc.Credits != 19 {
		t.Fatalf("credits %d", acc.Credits)
	}
	if _, _, _, c := db.Stats(); c != 19 {
		t.Fatalf("outstanding credits %d", c)
	}

	// another account must not delete the alias
	other, _ := db.Redeem(testPub(), "g20-other", 20, 1, now)
	db.AddAddress(other.ID, "b@example.org")
	if err := db.OffForAccount(other.ID, alias); !errors.Is(err, ErrUnknown) {
		t.Fatalf("foreign off: %v", err)
	}
	if err := db.OffForAccount(s.Acct, alias); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Lookup(alias); ok {
		t.Fatal("alias still there")
	}

	// forget: afterwards neither new nor off for this address
	if err := db.Forget(s.Acct, "a@example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.NewForAccount(s.Acct, "a@example.org"); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("after forget: %v", err)
	}

	// top up with a second voucher
	if a2, err := db.Redeem(pub, "g100-x", 100, 1, now); err != nil || a2.Credits != 119 {
		t.Fatalf("top up: %v %+v", err, a2)
	}
}

func TestDBCreditsRunOut(t *testing.T) {
	db, _ := newTestDB(t)
	pub := testPub()
	a, _ := db.Redeem(pub, "g1", 2, 1, time.Now())
	db.AddAddress(a.ID, "x@example.org")
	for i := 0; i < 2; i++ {
		if _, err := db.NewForAccount(a.ID, "x@example.org"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.NewForAccount(a.ID, "x@example.org"); !errors.Is(err, ErrNoCredit) {
		t.Fatalf("without credits: %v", err)
	}
}

func TestDBDevices(t *testing.T) {
	db, _ := newTestDB(t)
	p1, p2 := testPub(), testPub()
	a, _ := db.Redeem(p1, "g1", 5, 1, time.Now())
	if err := db.LinkKey(a.ID, a.Labels[0], p2); err != nil {
		t.Fatal(err)
	}
	if err := db.LinkKey(a.ID, [4]byte{9, 9, 9, 9}, testPub()); err == nil {
		t.Fatal("link via an unknown device")
	}
	if err := db.LinkKey(a.ID, a.Labels[0], p2); err == nil {
		t.Fatal("key linked twice")
	}
	s2, _ := db.Whoami(p2)
	if !s2.Has || s2.Acct != a.ID {
		t.Fatal("second device does not know the account")
	}
	acc, _ := db.Account(a.ID)
	n := 0
	for i, l := range acc.Labels {
		if l == s2.Label {
			n = i + 1
		}
	}
	if err := db.Revoke(a.ID, n); err != nil {
		t.Fatal(err)
	}
	if s, _ := db.Whoami(p2); s.Has {
		t.Fatal("revoked device can still log in")
	}
	// the key record is deleted afterwards, the key can start over
	if _, _, ok := db.keyRec(p2); ok {
		t.Fatal("key record still there")
	}
	if err := db.Revoke(a.ID, 1); err == nil {
		t.Fatal("last device revoked")
	}
	if s1, _ := db.Whoami(p1); !s1.Has {
		t.Fatal("first device lost")
	}
}

func TestDBReloadAcrossProcesses(t *testing.T) {
	db, key := newTestDB(t)
	db2, err := OpenDB(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	alias, err := db2.AdminAlias(key, "z@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Lookup(alias); ok {
		t.Fatal("visible before Refresh?")
	}
	if err := db.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got, ok := db.Lookup(alias); !ok || got != "z@example.org" {
		t.Fatal("not visible after Refresh")
	}
	// writing on top of a stale state reloads first and loses nothing
	a2, err := db2.AdminAlias(key, "y@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	a3, err := db.AdminAlias(key, "w@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	db2.Refresh()
	for _, a := range []string{alias, a2, a3} {
		if _, ok := db2.Lookup(a); !ok {
			t.Fatalf("%s missing", a)
		}
	}
}

func TestDBJournalReplay(t *testing.T) {
	db, key := newTestDB(t)
	alias, _ := db.AdminAlias(key, "j@example.org", "")
	// crash after the journal, before the in-place write: create the journal by hand
	i, _, _ := db.findAlias(alias)
	r := make([]byte, recLen)
	rand.Read(r)
	j := []byte(jrnMagic)
	j = binary.BigEndian.AppendUint16(j, 1)
	j = binary.BigEndian.AppendUint64(j, uint64(db.alias.off+i*recLen))
	j = binary.BigEndian.AppendUint32(j, recLen)
	j = append(j, r...)
	sum := sha256Sum(j)
	j = append(j, sum...)
	db.f.WriteAt(j, int64(db.jrnOff))
	db.Close()

	db2, err := OpenDB(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if !bytes.Equal(db2.region(db.alias, i), r) {
		t.Fatal("journal not replayed")
	}
	head := make([]byte, 4)
	db2.f.ReadAt(head, int64(db.jrnOff))
	if string(head) == jrnMagic {
		t.Fatal("journal not overwritten")
	}

	// a corrupt journal is ignored
	j[len(j)-1] ^= 1
	db2.f.WriteAt(j, int64(db.jrnOff))
	db2.Close()
	db3, err := OpenDB(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	db3.Close()
}

func TestDBNoPlaintextOnDisk(t *testing.T) {
	db, key := newTestDB(t)
	a, _ := db.Redeem(testPub(), "g20-secret", 20, 1, time.Now())
	db.AddAddress(a.ID, "secret@example.org")
	db.NewForAccount(a.ID, "secret@example.org")
	db.AdminAlias(key, "alsosecret@example.org", "")
	raw, _ := os.ReadFile(filepath.Join(db.Dir, DBFile))
	for _, s := range []string{"secret@", "example.org", "g20-secret"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("%q in plaintext on disk", s)
		}
	}
}

func TestDBOwners(t *testing.T) {
	db, key := newTestDB(t)
	nk, slot, err := db.AddOwner3(key)
	if err != nil || slot != 1 {
		t.Fatal(err, slot)
	}
	if _, err := db.CheckOwner(nk); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveOwner3(nk, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CheckOwner(nk); err == nil {
		t.Fatal("removed owner still valid")
	}
	if err := db.RemoveOwner3(key, 0); err == nil {
		t.Fatal("last owner removed")
	}
	if _, err := db.AdminAlias(testPub()[:32], "x@example.org", ""); !errors.Is(err, ErrOwnerKey) {
		t.Fatal("foreign owner key accepted")
	}
}

func TestDBVoucherExpiry(t *testing.T) {
	db, _ := newTestDB(t)
	jan := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	db.Redeem(testPub(), "g-old", 1, 1, jan)
	if !db.VoucherUsed("g-old") {
		t.Fatal("not recorded")
	}
	// vouchers are valid for up to three months, payments without a voucher arrive up to 90 days later
	db.Redeem(testPub(), "g-a", 1, 1, jan.AddDate(0, 4, 0))
	if !db.VoucherUsed("g-old") {
		t.Fatal("already free after 4 months")
	}
	db.Redeem(testPub(), "g-b", 1, 1, jan.AddDate(0, 6, 0))
	if db.VoucherUsed("g-old") {
		t.Fatal("still used after 6 months")
	}
}

func TestDBMigrateV1(t *testing.T) {
	dir, key := newTestTable(t)
	var aliases []string
	update(dir, func(tb *Table) error {
		for i := 0; i < 5; i++ {
			a, _ := tb.NewAlias(key, "old@example.org", "")
			aliases = append(aliases, a)
		}
		return nil
	})
	if err := CreateDB(dir, key); err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	n, err := db.MigrateV1(key)
	if err != nil || n != 5 {
		t.Fatal(n, err)
	}
	for _, a := range aliases {
		if got, ok := db.Lookup(a); !ok || got != "old@example.org" {
			t.Fatalf("v1 alias %s missing", a)
		}
		if _, err := db.AdminAlias(key, "x@example.org", a); !errors.Is(err, ErrExists) {
			t.Fatal("v1 alias can be created twice")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, dataFile)); err == nil {
		t.Fatal("aliases.bin still there")
	}
	if err := db.AdminOff(key, aliases[0]); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Lookup(aliases[0]); ok {
		t.Fatal("v1 alias not deleted")
	}
}

func TestDBStopAddress(t *testing.T) {
	db, key := newTestDB(t)
	a, _ := db.AdminAlias(key, "Victim@Example.org", "")
	if err := db.DropAlias(a, "someone@example.org"); !errors.Is(err, ErrUnknown) {
		t.Fatal("wrong sender deletes")
	}
	if err := db.DropAlias(a, "victim@example.org"); err != nil {
		t.Fatal(err)
	}
}

func TestDBCanSell(t *testing.T) {
	db, _ := newTestDB(t)
	if !db.CanSell(100) {
		t.Fatal("empty file does not sell")
	}
	db.tx(func(tx *txn) error { tx.addCredits(int64(db.alias.n) * 8 / 10); return nil })
	if db.CanSell(20) {
		t.Fatal("sold above 80 %")
	}
}

// usedAccts counts used slots in the account area (account and key records).
func usedAccts(db *DB) int { _, n, _, _ := db.Stats(); return n }

func labelIndex(t *testing.T, db *DB, acct [32]byte, pub []byte) int {
	t.Helper()
	_, l, ok := db.keyRec(pub)
	a, _ := db.Account(acct)
	for i, x := range a.Labels {
		if ok && x == l {
			return i + 1
		}
	}
	t.Fatal("device not in account")
	return 0
}

func TestDBRevokeFreesKeyRecord(t *testing.T) {
	db, _ := newTestDB(t)
	p1, p2 := testPub(), testPub()
	a, _ := db.Redeem(p1, "g1", 5, 1, time.Now())
	before := usedAccts(db)
	for range 3 {
		if err := db.LinkKey(a.ID, a.Labels[0], p2); err != nil {
			t.Fatal(err)
		}
		if err := db.Revoke(a.ID, labelIndex(t, db, a.ID, p2)); err != nil {
			t.Fatal(err)
		}
		// without p2 ever logging in again
		if n := usedAccts(db); n != before {
			t.Fatalf("used account slots %d, before %d", n, before)
		}
		if _, _, ok := db.keyRec(p2); ok {
			t.Fatal("key record still there")
		}
	}
	if s, _ := db.Whoami(p1); !s.Has {
		t.Fatal("first device lost")
	}
}

func TestDBRevokeOldFormatDevice(t *testing.T) {
	db, _ := newTestDB(t)
	p1, old, p3 := testPub(), testPub(), testPub()
	a, _ := db.Redeem(p1, "g1", 5, 1, time.Now())
	putOldDevice(t, db, a.ID, old)
	if err := db.LinkKey(a.ID, a.Labels[0], p3); err != nil {
		t.Fatal(err)
	}
	if s, _ := db.Whoami(old); !s.Has || s.Acct != a.ID {
		t.Fatal("old device cannot log in")
	}
	before := usedAccts(db)
	if err := db.Revoke(a.ID, labelIndex(t, db, a.ID, old)); err != nil {
		t.Fatal(err)
	}
	// old record: the slot is unknown, it stays until the next login (and nothing else is lost)
	if n := usedAccts(db); n != before {
		t.Fatalf("used slots %d, before %d", n, before)
	}
	for _, p := range [][]byte{p1, p3} {
		if s, _ := db.Whoami(p); !s.Has {
			t.Fatal("other device lost")
		}
	}
	// the revoked key can create its own account right away, without any other command first
	b, err := db.Redeem(old, "g2", 5, 1, time.Now())
	if err != nil || b.ID == a.ID {
		t.Fatalf("redeem after revoke: %v", err)
	}
	if n := usedAccts(db); n != before+1 {
		t.Fatalf("used slots %d, expected %d", n, before+1)
	}
}

func TestDBRevokedOldKeyCanLink(t *testing.T) {
	db, _ := newTestDB(t)
	p1, old := testPub(), testPub()
	a, _ := db.Redeem(p1, "g1", 5, 1, time.Now())
	b, _ := db.Redeem(testPub(), "g2", 5, 1, time.Now())
	putOldDevice(t, db, a.ID, old)
	if err := db.Revoke(a.ID, labelIndex(t, db, a.ID, old)); err != nil {
		t.Fatal(err)
	}
	if err := db.LinkKey(b.ID, b.Labels[0], old); err != nil {
		t.Fatalf("link after revoke: %v", err)
	}
	if s, _ := db.Whoami(old); !s.Has || s.Acct != b.ID {
		t.Fatal("new account not linked")
	}
}

// Paid vouchers are additionally marked used under their payment ID.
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
		t.Fatal("not recorded")
	}
}

// putOldDevice attaches a device in the old format, see DB.PutOldDevice.
func putOldDevice(t *testing.T, db *DB, acct [32]byte, pub []byte) {
	t.Helper()
	if err := db.PutOldDevice(acct, pub); err != nil {
		t.Fatal(err)
	}
}

func TestDBGrow(t *testing.T) {
	db, key := newTestDB(t)
	server, err := OpenDB(db.Dir) // the running server holds its own handle
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	alias := "abcdefghijklmnopqrstuvwxyz@example.test"
	if err := db.tx(func(tx *txn) error { tx.addCredits(7); _, err := tx.putAlias(alias, "a@example.org"); return err }); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{MinAliases, MinAliases + 8, MaxAliases + MinAliases} {
		if err := db.Grow(n); err == nil {
			t.Fatalf("grow %d accepted", n)
		}
	}
	if err := db.Grow(4 * MinAliases); err != nil {
		t.Fatal(err)
	}
	if err := server.Refresh(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*DB{db, server} {
		if got, ok := d.Lookup(alias); !ok || got != "a@example.org" {
			t.Fatalf("alias lost: %q %v", got, ok)
		}
		if a, _, _, cr := d.Stats(); a != 1 || cr != 7 || d.Capacity() != 4*MinAliases {
			t.Fatalf("aliases %d credit %d capacity %d", a, cr, d.Capacity())
		}
		if _, err := d.CheckOwner(key); err != nil {
			t.Fatal(err)
		}
	}
	// Writing through the server handle lands in the new file.
	other := "zyxwvutsrqponmlkjihgfedcba@example.test"
	if err := server.tx(func(tx *txn) error { _, err := tx.putAlias(other, "b@example.org"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := db.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Lookup(other); !ok {
		t.Fatal("write after grow lost")
	}
}
