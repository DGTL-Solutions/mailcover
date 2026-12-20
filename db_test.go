package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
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
		t.Fatal("Satzgrößen")
	}
	if db3Len > 48<<20 {
		t.Fatalf("Datei zu groß: %d", db3Len)
	}
	t.Logf("mailcover.bin: %d Byte", db3Len)
}

func TestDBAccountFlow(t *testing.T) {
	db, _ := newTestDB(t)
	now := time.Now()
	pub := testPub()

	if _, err := db.NewForAccount([32]byte{1}, "a@example.org"); !errors.Is(err, errNoAccount) {
		t.Fatalf("ohne Konto: %v", err)
	}
	a, err := db.Redeem(pub, "g20-test", 20, 1, now)
	if err != nil || a.Credits != 20 {
		t.Fatalf("redeem: %v %+v", err, a)
	}
	if _, err := db.Redeem(testPub(), "g20-test", 20, 1, now); !errors.Is(err, ErrUsed) {
		t.Fatalf("doppelt eingelöst: %v", err)
	}
	s, err := db.Whoami(pub)
	if err != nil || !s.Has || s.Acct != a.ID {
		t.Fatalf("whoami: %v %+v", err, s)
	}
	if _, err := db.NewForAccount(s.Acct, "a@example.org"); !errors.Is(err, errNotVerified) {
		t.Fatalf("unbestätigt: %v", err)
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
		t.Fatalf("Guthaben %d", acc.Credits)
	}
	if _, _, _, c := db.Stats(); c != 19 {
		t.Fatalf("offenes Guthaben %d", c)
	}

	// Ein fremdes Konto darf den Alias nicht löschen
	other, _ := db.Redeem(testPub(), "g20-other", 20, 1, now)
	db.AddAddress(other.ID, "b@example.org")
	if err := db.OffForAccount(other.ID, alias); !errors.Is(err, ErrUnknown) {
		t.Fatalf("fremdes off: %v", err)
	}
	if err := db.OffForAccount(s.Acct, alias); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Lookup(alias); ok {
		t.Fatal("Alias noch da")
	}

	// forget: danach weder new noch off an diese Adresse
	if err := db.Forget(s.Acct, "a@example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.NewForAccount(s.Acct, "a@example.org"); !errors.Is(err, errNotVerified) {
		t.Fatalf("nach forget: %v", err)
	}

	// Aufladen mit zweitem Gutschein
	if a2, err := db.Redeem(pub, "g100-x", 100, 1, now); err != nil || a2.Credits != 119 {
		t.Fatalf("aufladen: %v %+v", err, a2)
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
		t.Fatalf("ohne Guthaben: %v", err)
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
		t.Fatal("Verknüpfung über ein unbekanntes Gerät")
	}
	if err := db.LinkKey(a.ID, a.Labels[0], p2); err == nil {
		t.Fatal("Schlüssel doppelt verknüpft")
	}
	s2, _ := db.Whoami(p2)
	if !s2.Has || s2.Acct != a.ID {
		t.Fatal("zweites Gerät kennt Konto nicht")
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
		t.Fatal("gesperrtes Gerät meldet sich noch an")
	}
	// Der Schlüssel-Satz ist danach gelöscht, der Schlüssel kann neu anfangen
	if _, _, ok := db.keyRec(p2); ok {
		t.Fatal("Schlüssel-Satz noch da")
	}
	if err := db.Revoke(a.ID, 1); err == nil {
		t.Fatal("letztes Gerät gesperrt")
	}
	if s1, _ := db.Whoami(p1); !s1.Has {
		t.Fatal("erstes Gerät verloren")
	}
}

func TestDBReloadAcrossProcesses(t *testing.T) {
	db, key := newTestDB(t)
	db2, err := OpenDB(db.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	alias, err := db2.AdminAlias(key, "z@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Lookup(alias); ok {
		t.Fatal("vor Refresh schon sichtbar?")
	}
	if err := db.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got, ok := db.Lookup(alias); !ok || got != "z@example.org" {
		t.Fatal("nach Refresh nicht sichtbar")
	}
	// Schreiben über den alten Stand hinweg lädt erst neu und verliert nichts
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
			t.Fatalf("%s fehlt", a)
		}
	}
}

func TestDBJournalReplay(t *testing.T) {
	db, key := newTestDB(t)
	alias, _ := db.AdminAlias(key, "j@example.org", "")
	// Absturz nach dem Journal, vor dem Schreiben an Ort und Stelle: Journal von Hand anlegen
	i, _, _ := db.findAlias(alias)
	r := make([]byte, recLen)
	rand.Read(r)
	j := []byte(jrnMagic)
	j = binary.BigEndian.AppendUint16(j, 1)
	j = binary.BigEndian.AppendUint64(j, uint64(aliasOff+i*recLen))
	j = binary.BigEndian.AppendUint32(j, recLen)
	j = append(j, r...)
	sum := sha256Sum(j)
	j = append(j, sum...)
	db.f.WriteAt(j, int64(jrnOff))
	db.Close()

	db2, err := OpenDB(db.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if !bytes.Equal(db2.region(areaAlias, i), r) {
		t.Fatal("Journal nicht nachgeholt")
	}
	head := make([]byte, 4)
	db2.f.ReadAt(head, int64(jrnOff))
	if string(head) == jrnMagic {
		t.Fatal("Journal nicht überschrieben")
	}

	// Ein kaputtes Journal wird ignoriert
	j[len(j)-1] ^= 1
	db2.f.WriteAt(j, int64(jrnOff))
	db2.Close()
	db3, err := OpenDB(db.dir)
	if err != nil {
		t.Fatal(err)
	}
	db3.Close()
}

func TestDBNoPlaintextOnDisk(t *testing.T) {
	db, key := newTestDB(t)
	a, _ := db.Redeem(testPub(), "g20-secret", 20, 1, time.Now())
	db.AddAddress(a.ID, "geheim@example.org")
	db.NewForAccount(a.ID, "geheim@example.org")
	db.AdminAlias(key, "auchgeheim@example.org", "")
	raw, _ := os.ReadFile(filepath.Join(db.dir, dbFile))
	for _, s := range []string{"geheim", "example.org", "g20-secret"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("%q im Klartext auf der Platte", s)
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
		t.Fatal("entfernter Owner gilt noch")
	}
	if err := db.RemoveOwner3(key, 0); err == nil {
		t.Fatal("letzter Owner entfernt")
	}
	if _, err := db.AdminAlias(testPub()[:32], "x@example.org", ""); !errors.Is(err, ErrOwnerKey) {
		t.Fatal("fremder Owner-Key angenommen")
	}
}

func TestDBVoucherExpiry(t *testing.T) {
	db, _ := newTestDB(t)
	jan := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	db.Redeem(testPub(), "g-old", 1, 1, jan)
	if !db.VoucherUsed("g-old") {
		t.Fatal("nicht vermerkt")
	}
	// Gutscheine gelten bis zu drei Monate, Zahlungen ohne Gutschein kommen bis zu 90 Tage später
	db.Redeem(testPub(), "g-a", 1, 1, jan.AddDate(0, 4, 0))
	if !db.VoucherUsed("g-old") {
		t.Fatal("nach 4 Monaten schon frei")
	}
	db.Redeem(testPub(), "g-b", 1, 1, jan.AddDate(0, 6, 0))
	if db.VoucherUsed("g-old") {
		t.Fatal("nach 6 Monaten noch belegt")
	}
}

func TestDBMigrateV1(t *testing.T) {
	dir, key := newTestTable(t)
	var aliases []string
	update(dir, func(tb *Table) error {
		for i := 0; i < 5; i++ {
			a, _ := tb.NewAlias(key, "alt@example.org", "")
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
		if got, ok := db.Lookup(a); !ok || got != "alt@example.org" {
			t.Fatalf("v1-Alias %s fehlt", a)
		}
		if _, err := db.AdminAlias(key, "x@example.org", a); !errors.Is(err, ErrExists) {
			t.Fatal("v1-Alias doppelt anlegbar")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, dataFile)); err == nil {
		t.Fatal("aliases.bin noch da")
	}
	if err := db.AdminOff(key, aliases[0]); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Lookup(aliases[0]); ok {
		t.Fatal("v1-Alias nicht gelöscht")
	}
}

func TestDBStopAddress(t *testing.T) {
	db, key := newTestDB(t)
	a, _ := db.AdminAlias(key, "Opfer@Example.org", "")
	if err := db.DropAlias(a, "jemand@example.org"); !errors.Is(err, ErrUnknown) {
		t.Fatal("falscher Absender löscht")
	}
	if err := db.DropAlias(a, "opfer@example.org"); err != nil {
		t.Fatal(err)
	}
}

func TestDBCanSell(t *testing.T) {
	db, _ := newTestDB(t)
	if !db.CanSell(100) {
		t.Fatal("leere Datei verkauft nicht")
	}
	db.tx(func(tx *txn) error { tx.addCredits(nAliases * 8 / 10); return nil })
	if db.CanSell(20) {
		t.Fatal("über 80 % verkauft")
	}
}

// usedAccts zählt belegte Plätze im Konto-Bereich (Konto- und Schlüssel-Sätze).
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
	t.Fatal("Gerät nicht im Konto")
	return 0
}

// putOldDevice hängt ein Gerät im alten Format an: Etikett nur Zufall, Konto-Satz ohne das Byte danach.
func putOldDevice(t *testing.T, db *DB, acct [32]byte, pub []byte) {
	t.Helper()
	err := db.tx(func(tx *txn) error {
		a, _ := db.account(acct)
		var l [4]byte
		rand.Read(l[:])
		for i := range a.Labels {
			if a.Labels[i] == ([4]byte{}) {
				a.Labels[i] = l
				break
			}
		}
		id, k := deriveAcct(acct)
		i, _ := db.find(areaAcct, id)
		tx.put(areaAcct, i, seal(acctLen, id, k, a.marshal()[:1+4+maxAddr*16+maxDev*4+4+32+4]))
		kid, kk := deriveKey(pub)
		j, err := db.randomFreeSlot(areaAcct)
		if err != nil {
			return err
		}
		tx.put(areaAcct, j, seal(acctLen, kid, kk, append(append([]byte{recKey}, acct[:]...), l[:]...)))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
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
		// Ohne dass sich p2 je wieder meldet
		if n := usedAccts(db); n != before {
			t.Fatalf("belegte Konto-Plätze %d, vorher %d", n, before)
		}
		if _, _, ok := db.keyRec(p2); ok {
			t.Fatal("Schlüssel-Satz noch da")
		}
	}
	if s, _ := db.Whoami(p1); !s.Has {
		t.Fatal("erstes Gerät verloren")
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
		t.Fatal("altes Gerät meldet sich nicht an")
	}
	before := usedAccts(db)
	if err := db.Revoke(a.ID, labelIndex(t, db, a.ID, old)); err != nil {
		t.Fatal(err)
	}
	// Alter Satz: der Platz ist nicht bekannt, er bleibt bis zur nächsten Anmeldung (und sonst nichts geht verloren)
	if n := usedAccts(db); n != before {
		t.Fatalf("belegte Plätze %d, vorher %d", n, before)
	}
	for _, p := range [][]byte{p1, p3} {
		if s, _ := db.Whoami(p); !s.Has {
			t.Fatal("anderes Gerät verloren")
		}
	}
	// Der gesperrte Schlüssel kann gleich ein eigenes Konto anlegen, ohne vorher einen anderen Befehl
	b, err := db.Redeem(old, "g2", 5, 1, time.Now())
	if err != nil || b.ID == a.ID {
		t.Fatalf("redeem nach revoke: %v", err)
	}
	if n := usedAccts(db); n != before+1 {
		t.Fatalf("belegte Plätze %d, erwartet %d", n, before+1)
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
		t.Fatalf("link nach revoke: %v", err)
	}
	if s, _ := db.Whoami(old); !s.Has || s.Acct != b.ID {
		t.Fatal("neues Konto nicht verknüpft")
	}
}
