package main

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
		alias, err = tb.NewAlias(key, "ich@example.org", "")
		return
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(alias) != 26 {
		t.Fatalf("alias %q", alias)
	}
	tb, _ := loadTable(dir)
	if got, ok := tb.Lookup(alias); !ok || got != "ich@example.org" {
		t.Fatalf("lookup = %q %v", got, ok)
	}
	if _, ok := tb.Lookup(newAliasLocal()); ok {
		t.Fatal("ausgedachter Alias gefunden")
	}
	if n := used(t, tb, key); n != 1 {
		t.Fatalf("belegt %d", n)
	}

	// Datei ist immer gleich groß und enthält das Ziel nirgends im Klartext
	raw, _ := os.ReadFile(filepath.Join(dir, dataFile))
	if len(raw) != fileLen || bytes.Contains(raw, []byte("ich@example.org")) || bytes.Contains(raw, []byte(alias)) {
		t.Fatal("Klartext oder falsche Größe in der Datei")
	}

	if err := update(dir, func(tb *Table) error { return tb.Retarget(key, alias, "neu@example.net") }); err != nil {
		t.Fatal(err)
	}
	tb, _ = loadTable(dir)
	if got, _ := tb.Lookup(alias); got != "neu@example.net" {
		t.Fatalf("retarget: %q", got)
	}

	if err := update(dir, func(tb *Table) error { return tb.Off(key, alias) }); err != nil {
		t.Fatal(err)
	}
	tb, _ = loadTable(dir)
	if _, ok := tb.Lookup(alias); ok {
		t.Fatal("gelöschter Alias lebt noch")
	}
	if n := used(t, tb, key); n != 0 {
		t.Fatalf("belegt nach off %d", n)
	}
}

func TestWrongOwnerKey(t *testing.T) {
	dir, _ := newTestTable(t)
	err := update(dir, func(tb *Table) error {
		_, err := tb.NewAlias(testKey(), "ich@example.org", "")
		return err
	})
	if err != ErrOwnerKey {
		t.Fatalf("erwartet ErrOwnerKey, bekam %v", err)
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
			to := "u" + newAliasLocal()[:6] + "@example.org"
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
			t.Fatalf("%s -> %q, erwartet %q", a, got, to)
		}
	}
	if n := used(t, tb, key); n != 500 {
		t.Fatalf("belegt %d", n)
	}
}

// Ohne Backup: Nach Verlust der VM werden die Aliasse aus Bitwarden in eine neue Tabelle eingetragen.
func TestRestoreIntoNewTable(t *testing.T) {
	old, key := newTestTable(t)
	var alias string
	update(old, func(tb *Table) (err error) { alias, err = tb.NewAlias(key, "ich@example.org", ""); return })

	fresh, key2 := newTestTable(t)
	if err := update(fresh, func(tb *Table) error { _, err := tb.NewAlias(key2, "ich@example.org", alias); return err }); err != nil {
		t.Fatal(err)
	}
	tb, _ := loadTable(fresh)
	if got, ok := tb.Lookup(alias); !ok || got != "ich@example.org" {
		t.Fatalf("restore: %q %v", got, ok)
	}
	err := update(fresh, func(tb *Table) error { _, err := tb.NewAlias(key2, "x@example.org", alias); return err })
	if err != ErrExists {
		t.Fatalf("doppelt eingetragen: %v", err)
	}
}

func TestOffNeedsOwnerKey(t *testing.T) {
	dir, key := newTestTable(t)
	var alias string
	update(dir, func(tb *Table) (err error) { alias, err = tb.NewAlias(key, "a@example.org", ""); return })
	if err := update(dir, func(tb *Table) error { return tb.Off(testKey(), alias) }); err != ErrOwnerKey {
		t.Fatalf("erwartet ErrOwnerKey, bekam %v", err)
	}
	tb, _ := loadTable(dir)
	if _, ok := tb.Lookup(alias); !ok {
		t.Fatal("Alias ohne gültigen Owner-Key gelöscht")
	}
}

func TestNormalizeAlias(t *testing.T) {
	a := newAliasLocal()
	if got, ok := normalizeAlias(" " + string(bytes.ToUpper([]byte(a))) + "@Mailcover.de "); !ok || got != a {
		t.Fatalf("%q %v", got, ok)
	}
	for _, bad := range []string{"", "kurz", a + "x", a[:25] + "1", a[:25] + "!"} {
		if _, ok := normalizeAlias(bad); ok {
			t.Fatalf("%q sollte ungültig sein", bad)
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
	// Beide Owner sehen dieselbe Belegung und dürfen anlegen
	var a1, a2 string
	update(dir, func(tb *Table) (err error) { a1, err = tb.NewAlias(key, "a@example.org", ""); return })
	if err := update(dir, func(tb *Table) (err error) { a2, err = tb.NewAlias(second, "b@example.org", ""); return }); err != nil {
		t.Fatal(err)
	}
	tb, _ := loadTable(dir)
	if used(t, tb, key) != 2 || used(t, tb, second) != 2 {
		t.Fatal("Belegung nicht geteilt")
	}
	if err := update(dir, func(tb *Table) error { return tb.Off(second, a1) }); err != nil {
		t.Fatal(err)
	}
	// Letzten Owner nicht entfernen, zweiten schon; danach ist sein Key wertlos
	if err := update(dir, func(tb *Table) error { return tb.RemoveOwner(key, 1) }); err != nil {
		t.Fatal(err)
	}
	if err := update(dir, func(tb *Table) error { return tb.Off(second, a2) }); err != ErrOwnerKey {
		t.Fatalf("entfernter Owner darf noch: %v", err)
	}
	if err := update(dir, func(tb *Table) error { return tb.RemoveOwner(key, 0) }); err == nil {
		t.Fatal("letzter Owner entfernt")
	}
	tb, _ = loadTable(dir)
	if got, ok := tb.Lookup(a2); !ok || got != "b@example.org" {
		t.Fatal("Alias des entfernten Owners muss weiterleiten")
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
		t.Fatalf("erwartet ErrFull, bekam %v", err)
	}
}
