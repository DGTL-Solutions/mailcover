package store

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testKey() []byte {
	k := make([]byte, 32)
	rand.Read(k)
	return k
}

func newTestTable(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	key := testKey()
	data, err := newTableData(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(dir, data); err != nil {
		t.Fatal(err)
	}
	return dir, key
}

func TestSizes(t *testing.T) {
	if recLen != 328 || ownerLen != 72 || headerLen != 1137 || fileLen != 1137+4096*328 {
		t.Fatalf("recLen=%d fileLen=%d", recLen, fileLen)
	}
}

func TestNewLookupOffRetarget(t *testing.T) {
	dir, key := newTestTable(t)
	var alias string
	err := update(dir, func(tb *Table) (err error) {
		alias, err = tb.NewAlias(key, "me@example.org", "")
		return
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(alias) != 26 {
		t.Fatalf("alias %q", alias)
	}
	tb, _ := loadTable(dir)
	if got, ok := tb.Lookup(alias); !ok || got != "me@example.org" {
		t.Fatalf("lookup = %q %v", got, ok)
	}
	if _, ok := tb.Lookup(NewAliasLocal()); ok {
		t.Fatal("made-up alias found")
	}
	if n := used(t, tb, key); n != 1 {
		t.Fatalf("used %d", n)
	}

	// the file always has the same size and never contains the target in plaintext
	raw, _ := os.ReadFile(filepath.Join(dir, dataFile))
	if len(raw) != fileLen || bytes.Contains(raw, []byte("me@example.org")) || bytes.Contains(raw, []byte(alias)) {
		t.Fatal("plaintext or wrong size in the file")
	}

	if err := update(dir, func(tb *Table) error { return tb.Retarget(key, alias, "new@example.net") }); err != nil {
		t.Fatal(err)
	}
	tb, _ = loadTable(dir)
	if got, _ := tb.Lookup(alias); got != "new@example.net" {
		t.Fatalf("retarget: %q", got)
	}

	if err := update(dir, func(tb *Table) error { return tb.Off(key, alias) }); err != nil {
		t.Fatal(err)
	}
	tb, _ = loadTable(dir)
	if _, ok := tb.Lookup(alias); ok {
		t.Fatal("deleted alias still alive")
	}
	if n := used(t, tb, key); n != 0 {
		t.Fatalf("used after off %d", n)
	}
}

func TestWrongOwnerKey(t *testing.T) {
	dir, _ := newTestTable(t)
	err := update(dir, func(tb *Table) error {
		_, err := tb.NewAlias(testKey(), "me@example.org", "")
		return err
	})
	if err != ErrOwnerKey {
		t.Fatalf("expected ErrOwnerKey, got %v", err)
	}
}

func used(t *testing.T, tb *Table, key []byte) int {
	t.Helper()
	bm, err := tb.openBitmap(key)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := 0; i < slotCount; i++ {
		if bit(bm, i) {
			n++
		}
	}
	return n
}

func TestManyAliasesNoOverwrite(t *testing.T) {
	dir, key := newTestTable(t)
	targets := map[string]string{}
	err := update(dir, func(tb *Table) error {
		for i := 0; i < 500; i++ {
			to := "u" + NewAliasLocal()[:6] + "@example.org"
			a, err := tb.NewAlias(key, to, "")
			if err != nil {
				return err
			}
			targets[a] = to
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	tb, _ := loadTable(dir)
	for a, to := range targets {
		if got, ok := tb.Lookup(a); !ok || got != to {
			t.Fatalf("%s -> %q, expected %q", a, got, to)
		}
	}
	if n := used(t, tb, key); n != 500 {
		t.Fatalf("used %d", n)
	}
}

// Without a backup: after losing the VM, the aliases from Bitwarden are entered into a new table.
func TestRestoreIntoNewTable(t *testing.T) {
	old, key := newTestTable(t)
	var alias string
	update(old, func(tb *Table) (err error) { alias, err = tb.NewAlias(key, "me@example.org", ""); return })

	fresh, key2 := newTestTable(t)
	if err := update(fresh, func(tb *Table) error { _, err := tb.NewAlias(key2, "me@example.org", alias); return err }); err != nil {
		t.Fatal(err)
	}
	tb, _ := loadTable(fresh)
	if got, ok := tb.Lookup(alias); !ok || got != "me@example.org" {
		t.Fatalf("restore: %q %v", got, ok)
	}
	err := update(fresh, func(tb *Table) error { _, err := tb.NewAlias(key2, "x@example.org", alias); return err })
	if err != ErrExists {
		t.Fatalf("entered twice: %v", err)
	}
}

func TestOffNeedsOwnerKey(t *testing.T) {
	dir, key := newTestTable(t)
	var alias string
	update(dir, func(tb *Table) (err error) { alias, err = tb.NewAlias(key, "a@example.org", ""); return })
	if err := update(dir, func(tb *Table) error { return tb.Off(testKey(), alias) }); err != ErrOwnerKey {
		t.Fatalf("expected ErrOwnerKey, got %v", err)
	}
	tb, _ := loadTable(dir)
	if _, ok := tb.Lookup(alias); !ok {
		t.Fatal("alias deleted without a valid owner key")
	}
}

func TestNormalizeAlias(t *testing.T) {
	a := NewAliasLocal()
	if got, ok := NormalizeAlias(" " + string(bytes.ToUpper([]byte(a))) + "@Mailcover.de "); !ok || got != a {
		t.Fatalf("%q %v", got, ok)
	}
	for _, bad := range []string{"", "short", a + "x", a[:25] + "1", a[:25] + "!"} {
		if _, ok := NormalizeAlias(bad); ok {
			t.Fatalf("%q should be invalid", bad)
		}
	}
}

func TestOwners(t *testing.T) {
	dir, key := newTestTable(t)
	var second []byte
	var slot int
	if err := update(dir, func(tb *Table) (err error) { second, slot, err = tb.AddOwner(key); return }); err != nil {
		t.Fatal(err)
	}
	if slot != 1 || len(second) != 32 {
		t.Fatalf("slot %d len %d", slot, len(second))
	}
	// both owners see the same usage and may create aliases
	var a1, a2 string
	update(dir, func(tb *Table) (err error) { a1, err = tb.NewAlias(key, "a@example.org", ""); return })
	if err := update(dir, func(tb *Table) (err error) { a2, err = tb.NewAlias(second, "b@example.org", ""); return }); err != nil {
		t.Fatal(err)
	}
	tb, _ := loadTable(dir)
	if used(t, tb, key) != 2 || used(t, tb, second) != 2 {
		t.Fatal("usage not shared")
	}
	if err := update(dir, func(tb *Table) error { return tb.Off(second, a1) }); err != nil {
		t.Fatal(err)
	}
	// the last owner cannot be removed, the second one can; afterwards its key is worthless
	if err := update(dir, func(tb *Table) error { return tb.RemoveOwner(key, 1) }); err != nil {
		t.Fatal(err)
	}
	if err := update(dir, func(tb *Table) error { return tb.Off(second, a2) }); err != ErrOwnerKey {
		t.Fatalf("removed owner still allowed: %v", err)
	}
	if err := update(dir, func(tb *Table) error { return tb.RemoveOwner(key, 0) }); err == nil {
		t.Fatal("last owner removed")
	}
	tb, _ = loadTable(dir)
	if got, ok := tb.Lookup(a2); !ok || got != "b@example.org" {
		t.Fatal("alias of the removed owner must still forward")
	}
}

func TestFull(t *testing.T) {
	dir, key := newTestTable(t)
	err := update(dir, func(tb *Table) error {
		for i := 0; i < slotCount; i++ {
			if _, err := tb.NewAlias(key, "x@example.org", ""); err != nil {
				return err
			}
		}
		_, err := tb.NewAlias(key, "x@example.org", "")
		return err
	})
	if !errors.Is(err, ErrFull) {
		t.Fatalf("expected ErrFull, got %v", err)
	}
}
