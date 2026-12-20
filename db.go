package main

// Speicher ab v2: eine Datei fester Größe mit drei Bereichen und einem Journal.
//
//	Datei  = Kopf ‖ Journal ‖ Aliasse ‖ Konten ‖ Gutscheine
//	Kopf   = "MCOVER03" ‖ Generation(8) ‖ 8 × Owner-Platz(72) ‖ Nonce(24) ‖ XChaCha20-Poly1305(dk, Meta, AD = Magic)
//	Meta   = Bitmap Aliasse ‖ Bitmap Konten ‖ Bitmap Gutscheine ‖ Monat je Gutschein(2) ‖ Owner-Maske(1) ‖ offenes Guthaben(8)
//	Satz   = id(32) ‖ Nonce(24) ‖ XChaCha20-Poly1305(k, Klartext, AD = id)
//
// Ein Satz öffnet sich nur mit dem, woraus id und k abgeleitet sind: Alias, öffentlicher SSH-Schlüssel,
// Konto-ID oder Gutschein. Freie Plätze sind Zufall. dk schützt nur die Belegung und die Summe des
// offenen Guthabens, er liegt in der Datei dk im Datenordner und in den Owner-Plätzen.
//
// Geschrieben wird an Ort und Stelle: erst alle Änderungen ins Journal, dann an ihre Stellen, dann das
// Journal mit Zufall überschreiben. Ein Absturz dazwischen wird beim nächsten Öffnen nachgeholt.

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	magic3   = "MCOVER03"
	salt2    = "mailcover-v2"
	dbFile   = "mailcover.bin"
	dkFile   = "dk"
	nAliases = 1 << 16
	nAccts   = 1 << 16
	nVouch   = 1 << 16
	acctLen  = 192
	vouchLen = 80

	metaLen  = nAliases/8 + nAccts/8 + nVouch/8 + nVouch*2 + 1 + 8
	ownOff3  = len(magic3) + 8
	metaOff  = ownOff3 + owners*ownerLen
	head3Len = metaOff + nonceLen + metaLen + tagLen
	jrnOff   = head3Len
	jrnLen   = 4 + 2 + metaLen + 4*(12+acctLen) + 2*(12+recLen) + 12*8 + 32 + 4096
	aliasOff = jrnOff + jrnLen
	acctOff  = aliasOff + nAliases*recLen
	vouchOff = acctOff + nAccts*acctLen
	db3Len   = vouchOff + nVouch*vouchLen

	acctPt  = acctLen - idLen - nonceLen - tagLen  // 120
	vouchPt = vouchLen - idLen - nonceLen - tagLen // 8
	maxAddr = 3
	maxDev  = 5
)

// Bereiche in der Datei und in der Meta-Bitmap.
type area struct {
	off, n, size, bm int
}

var (
	areaAlias = area{aliasOff, nAliases, recLen, 0}
	areaAcct  = area{acctOff, nAccts, acctLen, nAliases / 8}
	areaVouch = area{vouchOff, nVouch, vouchLen, nAliases/8 + nAccts/8}
)

const (
	monthOff     = nAliases/8 + nAccts/8 + nVouch/8
	ownerMaskOff = monthOff + nVouch*2
	creditOff    = ownerMaskOff + 1
)

var (
	errNoPull   = errors.New("pull is not active on this account: buy pull")
	ErrNoCredit = errors.New("no credits left, buy more: buy 20")
	ErrNoSpace  = errors.New("no free slots right now, please try again later")
	ErrUsed     = errors.New("this voucher was already redeemed")
)

// ---------- Ableitungen ----------

func kdf(secret []byte, info string, n int) []byte {
	k, _ := hkdf.Key(sha256.New, secret, []byte(salt2), "mailcover/v2/"+info, n)
	return k
}

func deriveAlias2(alias string) (id, k []byte) {
	return kdf([]byte(alias), "alias-id", idLen), kdf([]byte(alias), "alias-key", 32)
}

// Schlüssel-Satz: aus dem öffentlichen SSH-Schlüssel im Wire-Format.
func deriveKey(pub []byte) (id, k []byte) {
	h := sha256.Sum256(pub)
	return kdf(h[:], "key-id", idLen), kdf(h[:], "key-key", 32)
}

func deriveAcct(acct [32]byte) (id, k []byte) {
	return kdf(acct[:], "account-id", idLen), kdf(acct[:], "account-key", 32)
}

func deriveVoucher(v string) (id, k []byte) {
	return kdf([]byte(v), "voucher-id", idLen), kdf([]byte(v), "voucher-key", 32)
}

// argonSem begrenzt Argon2id auf 2 gleichzeitige Rechnungen zu je 64 MiB.
var argonSem = make(chan struct{}, 2)

func addrHash(acct [32]byte, addr string) [16]byte {
	argonSem <- struct{}{}
	defer func() { <-argonSem }()
	return [16]byte(argon2.IDKey([]byte(addr), acct[:], 3, 64*1024, 1, 16))
}

func seal(size int, id, k, pt []byte) []byte {
	aead, _ := chacha20poly1305.NewX(k)
	p := make([]byte, size-idLen-nonceLen-tagLen)
	copy(p, pt)
	rec := make([]byte, idLen+nonceLen, size)
	copy(rec, id)
	rand.Read(rec[idLen:])
	rec = aead.Seal(rec, rec[idLen:idLen+nonceLen], p, id)
	clear(p)
	return rec
}

func unseal(rec, id, k []byte) ([]byte, bool) {
	if !bytes.Equal(rec[:idLen], id) {
		return nil, false
	}
	aead, _ := chacha20poly1305.NewX(k)
	pt, err := aead.Open(nil, rec[idLen:idLen+nonceLen], rec[idLen+nonceLen:], id)
	return pt, err == nil
}

// ---------- Datei im RAM ----------

type DB struct {
	mu    sync.RWMutex
	dir   string
	f     *os.File
	data  []byte
	dk    []byte
	meta  []byte
	gen   uint64
	stale bool // Journal geschrieben, an Ort und Stelle aber nicht sicher: vor dem nächsten Vorgang neu laden
	idx   [3]map[[idLen]byte]int32
}

func (db *DB) region(a area, i int) []byte {
	o := a.off + i*a.size
	return db.data[o : o+a.size]
}

func (db *DB) used(a area, i int) bool { return bit(db.meta[a.bm:], i) }

func (db *DB) areaIdx(a area) map[[idLen]byte]int32 {
	switch a {
	case areaAlias:
		return db.idx[0]
	case areaAcct:
		return db.idx[1]
	}
	return db.idx[2]
}

// find sucht einen belegten Satz mit dieser id.
func (db *DB) find(a area, id []byte) (int, bool) {
	i, ok := db.areaIdx(a)[[idLen]byte(id)]
	if !ok || !db.used(a, int(i)) {
		return 0, false
	}
	return int(i), true
}

func (db *DB) count(a area) int {
	n := 0
	for _, b := range db.meta[a.bm : a.bm+a.n/8] {
		for ; b != 0; b &= b - 1 {
			n++
		}
	}
	return n
}

func (db *DB) credits() uint64 { return binary.BigEndian.Uint64(db.meta[creditOff:]) }

// OpenDB öffnet die Datei, holt ein offenes Journal nach und liest alles in den Speicher.
func OpenDB(dir string) (*DB, error) {
	dk, err := os.ReadFile(filepath.Join(dir, dkFile))
	if err != nil {
		return nil, fmt.Errorf("dk fehlt: %w", err)
	}
	if len(dk) != 32 {
		return nil, errors.New("dk ist kaputt")
	}
	f, err := os.OpenFile(filepath.Join(dir, dbFile), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	db := &DB{dir: dir, f: f, dk: dk}
	err = db.locked(func() error { return db.load() })
	if err != nil {
		f.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) Close() error { return db.f.Close() }

// locked hält die Dateisperre, damit Server und CLI nie gleichzeitig schreiben.
func (db *DB) locked(fn func() error) error {
	lock, err := os.OpenFile(filepath.Join(db.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return fn()
}

// load liest die ganze Datei neu. Nur unter Sperre aufrufen.
func (db *DB) load() error {
	if err := db.replay(); err != nil {
		return err
	}
	data := make([]byte, db3Len)
	if _, err := db.f.ReadAt(data, 0); err != nil {
		return fmt.Errorf("keine mailcover-Datei: %w", err)
	}
	if string(data[:len(magic3)]) != magic3 {
		return errors.New("keine mailcover-Datei")
	}
	aead, _ := chacha20poly1305.NewX(db.dk)
	h := data[metaOff:head3Len]
	meta, err := aead.Open(nil, h[:nonceLen], h[nonceLen:], []byte(magic3))
	if err != nil {
		return errors.New("dk passt nicht zur Datei")
	}
	db.data, db.meta = data, meta
	db.gen = binary.BigEndian.Uint64(data[len(magic3):])
	for n, a := range []area{areaAlias, areaAcct, areaVouch} {
		m := make(map[[idLen]byte]int32, a.n)
		for i := 0; i < a.n; i++ {
			if bit(meta[a.bm:], i) {
				m[[idLen]byte(db.region(a, i)[:idLen])] = int32(i)
			}
		}
		db.idx[n] = m
	}
	return nil
}

// Refresh lädt neu, wenn ein anderer Prozess geschrieben hat.
func (db *DB) Refresh() error {
	var g [8]byte
	if _, err := db.f.ReadAt(g[:], int64(len(magic3))); err != nil {
		return err
	}
	pending, err := db.journalPending()
	if err != nil {
		return err
	}
	db.mu.RLock()
	same := binary.BigEndian.Uint64(g[:]) == db.gen && !db.stale
	db.mu.RUnlock()
	if same && !pending {
		return nil
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.locked(func() error {
		if err := db.load(); err != nil {
			return err
		}
		db.stale = false
		return nil
	})
}

// ---------- Schreiben ----------

type change struct {
	off  int
	data []byte
}

// txn sammelt Änderungen eines Vorgangs. Sie stehen sofort im RAM, auf die Platte kommen sie alle zusammen.
type txn struct {
	db    *DB
	chg   []change
	dirty bool // RAM verändert (auch nur die Meta)
}

func (t *txn) put(a area, i int, rec []byte) {
	idx := t.db.areaIdx(a)
	if t.db.used(a, i) {
		delete(idx, [idLen]byte(t.db.region(a, i)[:idLen]))
	}
	copy(t.db.region(a, i), rec)
	setBit(t.db.meta[a.bm:], i, true)
	idx[[idLen]byte(rec[:idLen])] = int32(i)
	t.chg = append(t.chg, change{a.off + i*a.size, rec})
	t.dirty = true
}

func (t *txn) free(a area, i int) {
	r := make([]byte, a.size)
	rand.Read(r)
	delete(t.db.areaIdx(a), [idLen]byte(t.db.region(a, i)[:idLen]))
	copy(t.db.region(a, i), r)
	setBit(t.db.meta[a.bm:], i, false)
	t.chg = append(t.chg, change{a.off + i*a.size, r})
	t.dirty = true
}

func (t *txn) addCredits(d int64) {
	c := int64(t.db.credits()) + d
	if c < 0 {
		c = 0
	}
	binary.BigEndian.PutUint64(t.db.meta[creditOff:], uint64(c))
	t.dirty = true
}

// randomFreeSlot wählt einen zufälligen freien Platz, damit die Reihenfolge nichts verrät.
func (db *DB) randomFreeSlot(a area) (int, error) {
	free := make([]int32, 0, 1024)
	for i := 0; i < a.n; i++ {
		if !db.used(a, i) {
			free = append(free, int32(i))
		}
	}
	if len(free) == 0 {
		return 0, ErrNoSpace
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(free))))
	return int(free[n.Int64()]), nil
}

// tx führt fn unter Sperre aus und schreibt die Änderungen ins Journal und dann an Ort und Stelle.
// Vorher wird ein offenes Journal eines abgestürzten anderen Prozesses nachgeholt.
// Bei einem Fehler in fn wird neu geladen, falls fn den RAM schon geändert hatte.
// Steht das Journal einmal sicher auf der Platte, gilt der Vorgang als geschehen: Scheitert danach das
// Schreiben an Ort und Stelle, holt das nächste Laden es aus dem Journal nach.
func (db *DB) tx(fn func(t *txn) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.locked(func() error {
		var g [8]byte
		if _, err := db.f.ReadAt(g[:], int64(len(magic3))); err != nil {
			return err
		}
		pending, err := db.journalPending()
		if err != nil {
			return err
		}
		if pending || db.stale || binary.BigEndian.Uint64(g[:]) != db.gen {
			if err := db.load(); err != nil {
				return err
			}
			db.stale = false
		}
		t := &txn{db: db}
		if err := fn(t); err != nil {
			if t.dirty {
				if lerr := db.load(); lerr != nil {
					db.stale = true // RAM nicht vertrauen, der nächste Vorgang lädt zuerst
					return lerr
				}
			}
			return err
		}
		if len(t.chg) == 0 && !t.dirty {
			return nil
		}
		db.gen++
		binary.BigEndian.PutUint64(db.data[len(magic3):], db.gen)
		aead, _ := chacha20poly1305.NewX(db.dk)
		h := db.data[metaOff:head3Len]
		rand.Read(h[:nonceLen])
		aead.Seal(h[nonceLen:nonceLen], h[:nonceLen], db.meta, []byte(magic3))
		t.chg = append(t.chg, change{len(magic3), db.data[len(magic3) : len(magic3)+8]}, change{metaOff, h})
		journaled, err := db.commit(t.chg)
		if err != nil {
			if journaled {
				db.stale = true // steht im Journal, wird beim nächsten Vorgang nachgeholt
				return nil
			}
			if db.load() != nil {
				db.stale = true
			}
			return err
		}
		return nil
	})
}

// journalPending: liegt ein gültiges, noch nicht gelöschtes Journal in der Datei?
func (db *DB) journalPending() (bool, error) {
	var m [4]byte
	if _, err := db.f.ReadAt(m[:], int64(jrnOff)); err != nil {
		return false, err
	}
	return string(m[:]) == jrnMagic, nil
}

const jrnMagic = "JRN3"

// commit liefert journaled = true, sobald das Journal sicher auf der Platte steht.
func (db *DB) commit(chg []change) (journaled bool, err error) {
	j := []byte(jrnMagic)
	j = binary.BigEndian.AppendUint16(j, uint16(len(chg)))
	for _, c := range chg {
		j = binary.BigEndian.AppendUint64(j, uint64(c.off))
		j = binary.BigEndian.AppendUint32(j, uint32(len(c.data)))
		j = append(j, c.data...)
	}
	sum := sha256.Sum256(j)
	j = append(j, sum[:]...)
	if len(j) > jrnLen {
		return false, errors.New("journal zu klein")
	}
	if _, err := db.f.WriteAt(j, int64(jrnOff)); err != nil {
		return false, err
	}
	if err := db.f.Sync(); err != nil {
		// Ob es auf der Platte steht, ist offen: ungültig machen, dann gilt sicher nichts
		db.wipeJournal(len(j))
		return false, err
	}
	for _, c := range chg {
		if _, err := db.f.WriteAt(c.data, int64(c.off)); err != nil {
			return true, err
		}
	}
	if err := db.f.Sync(); err != nil {
		return true, err
	}
	return true, db.wipeJournal(len(j))
}

func (db *DB) wipeJournal(n int) error {
	r := make([]byte, n)
	rand.Read(r)
	if _, err := db.f.WriteAt(r, int64(jrnOff)); err != nil {
		return err
	}
	return db.f.Sync()
}

// replay holt ein vollständiges Journal nach. Ein unvollständiges wird verworfen, dann wurde noch
// nichts an Ort und Stelle geschrieben.
func (db *DB) replay() error {
	j := make([]byte, jrnLen)
	if _, err := db.f.ReadAt(j, int64(jrnOff)); err != nil {
		return err
	}
	if string(j[:4]) != jrnMagic {
		return nil
	}
	n := int(binary.BigEndian.Uint16(j[4:]))
	p := 6
	var chg []change
	for k := 0; k < n; k++ {
		if p+12 > len(j) {
			return db.wipeJournal(4) // unvollständig: verwerfen, sonst lädt jeder Vorgang neu
		}
		off := int(binary.BigEndian.Uint64(j[p:]))
		l := int(binary.BigEndian.Uint32(j[p+8:]))
		p += 12
		if l > len(j)-p || off < 0 || off+l > db3Len || off < len(magic3) {
			return db.wipeJournal(4) // unvollständig: verwerfen, sonst lädt jeder Vorgang neu
		}
		chg = append(chg, change{off, j[p : p+l]})
		p += l
	}
	if p+32 > len(j) {
		return db.wipeJournal(4) // unvollständig: verwerfen, sonst lädt jeder Vorgang neu
	}
	if sum := sha256.Sum256(j[:p]); !bytes.Equal(sum[:], j[p:p+32]) {
		return db.wipeJournal(4) // unvollständig: verwerfen, sonst lädt jeder Vorgang neu
	}
	for _, c := range chg {
		if _, err := db.f.WriteAt(c.data, int64(c.off)); err != nil {
			return err
		}
	}
	if err := db.f.Sync(); err != nil {
		return err
	}
	return db.wipeJournal(p + 32)
}

// ---------- Anlegen ----------

// CreateDB legt Datei und dk an. ownerKey verpackt dk in Owner-Platz 0.
func CreateDB(dir string, ownerKey []byte) error {
	if _, err := os.Stat(filepath.Join(dir, dbFile)); err == nil {
		return errors.New("mailcover.bin existiert schon")
	}
	aead, err := ownerAEAD3(ownerKey)
	if err != nil {
		return err
	}
	dk := make([]byte, 32)
	rand.Read(dk)
	data := make([]byte, db3Len)
	rand.Read(data)
	copy(data, magic3)
	binary.BigEndian.PutUint64(data[len(magic3):], 1)
	nonce := data[ownOff3 : ownOff3+nonceLen]
	aead.Seal(data[ownOff3+nonceLen:ownOff3+nonceLen], nonce, dk, ownerAD3(0))
	meta := make([]byte, metaLen)
	meta[ownerMaskOff] = 1
	h := data[metaOff:head3Len]
	mk, _ := chacha20poly1305.NewX(dk)
	mk.Seal(h[nonceLen:nonceLen], h[:nonceLen], meta, []byte(magic3))
	if err := os.WriteFile(filepath.Join(dir, dkFile), dk, 0o600); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".mailcover.bin.new")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if f, err := os.Open(tmp); err == nil {
		f.Sync()
		f.Close()
	}
	return os.Rename(tmp, filepath.Join(dir, dbFile))
}

func ownerAEAD3(ownerKey []byte) (interface {
	Seal(dst, nonce, pt, ad []byte) []byte
	Open(dst, nonce, ct, ad []byte) ([]byte, error)
}, error) {
	if len(ownerKey) != 32 {
		return nil, errors.New("Owner-Key muss 32 Byte (base64) lang sein")
	}
	return chacha20poly1305.NewX(kdf(ownerKey, "owner", 32))
}

func ownerAD3(i int) []byte { return append([]byte(magic3), byte(i)) }

func (db *DB) ownerSlot(i int) []byte {
	o := ownOff3 + i*ownerLen
	return db.data[o : o+ownerLen]
}

// CheckOwner prüft, ob der Owner-Key einen belegten Owner-Platz öffnet, und liefert seine Nummer.
func (db *DB) CheckOwner(ownerKey []byte) (int, error) {
	aead, err := ownerAEAD3(ownerKey)
	if err != nil {
		return 0, err
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	for i := 0; i < owners; i++ {
		if db.meta[ownerMaskOff]&(1<<i) == 0 {
			continue
		}
		o := db.ownerSlot(i)
		if dk, err := aead.Open(nil, o[:nonceLen], o[nonceLen:], ownerAD3(i)); err == nil && bytes.Equal(dk, db.dk) {
			return i, nil
		}
	}
	return 0, ErrOwnerKey
}

// AddOwner3 würfelt einen weiteren Owner-Key.
func (db *DB) AddOwner3(ownerKey []byte) ([]byte, int, error) {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return nil, 0, err
	}
	var nk []byte
	slot := -1
	err := db.tx(func(t *txn) error {
		for i := 0; i < owners; i++ {
			if db.meta[ownerMaskOff]&(1<<i) != 0 {
				continue
			}
			nk = make([]byte, 32)
			rand.Read(nk)
			aead, _ := ownerAEAD3(nk)
			o := db.ownerSlot(i)
			rand.Read(o[:nonceLen])
			aead.Seal(o[nonceLen:nonceLen], o[:nonceLen], db.dk, ownerAD3(i))
			db.meta[ownerMaskOff] |= 1 << i
			t.chg = append(t.chg, change{ownOff3 + i*ownerLen, o})
			slot = i
			return nil
		}
		return ErrOwners
	})
	return nk, slot, err
}

// RemoveOwner3 überschreibt einen Owner-Platz mit Zufall. Der letzte bleibt.
func (db *DB) RemoveOwner3(ownerKey []byte, i int) error {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return err
	}
	return db.tx(func(t *txn) error {
		m := db.meta[ownerMaskOff]
		if i < 0 || i >= owners || m&(1<<i) == 0 {
			return fmt.Errorf("Owner-Platz %d ist nicht belegt", i)
		}
		if m == 1<<i {
			return errors.New("das ist der letzte Owner, er bleibt")
		}
		o := db.ownerSlot(i)
		rand.Read(o)
		db.meta[ownerMaskOff] &^= 1 << i
		t.chg = append(t.chg, change{ownOff3 + i*ownerLen, o})
		return nil
	})
}

// ---------- Aliasse ----------

// Lookup liefert das Ziel eines Alias. v2-Sätze zuerst, dann übernommene v1-Sätze.
func (db *DB) Lookup(alias string) (string, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	_, t, ok := db.findAlias(alias)
	return t, ok
}

func (db *DB) findAlias(alias string) (int, string, bool) {
	id, k := deriveAlias2(alias)
	if i, ok := db.find(areaAlias, id); ok {
		if pt, ok := unseal(db.region(areaAlias, i), id, k); ok && int(pt[0]) < ptLen {
			return i, string(pt[1 : 1+int(pt[0])]), true
		}
	}
	id, k = derive(alias) // v1
	if i, ok := db.find(areaAlias, id); ok {
		if t, ok := openRecord(db.region(areaAlias, i), id, k); ok {
			return i, t, true
		}
	}
	return 0, "", false
}

func (db *DB) aliasTaken(alias string) bool {
	id2, _ := deriveAlias2(alias)
	id1, _ := derive(alias)
	_, a := db.find(areaAlias, id2)
	_, b := db.find(areaAlias, id1)
	return a || b
}

func sealAlias(alias, target string) []byte {
	id, k := deriveAlias2(alias)
	pt := make([]byte, ptLen)
	pt[0] = byte(len(target))
	copy(pt[1:], target)
	return seal(recLen, id, k, pt)
}

// putPullAlias legt einen Alias mit Pull-Ziel an (nicht über validTarget, das Ziel ist keine Adresse).
func (t *txn) putPullAlias(target string) (string, error) {
	alias := newAliasLocal()
	for t.db.aliasTaken(alias) {
		alias = newAliasLocal()
	}
	i, err := t.db.randomFreeSlot(areaAlias)
	if err != nil {
		return "", err
	}
	t.put(areaAlias, i, sealAlias(alias, target))
	return alias, nil
}

// putAlias legt einen Alias an. Ist alias leer, wird einer gewürfelt.
func (t *txn) putAlias(alias, target string) (string, error) {
	if err := validTarget(target); err != nil {
		return "", err
	}
	if alias == "" {
		for alias = newAliasLocal(); t.db.aliasTaken(alias); alias = newAliasLocal() {
		}
	} else if t.db.aliasTaken(alias) {
		return "", ErrExists
	}
	i, err := t.db.randomFreeSlot(areaAlias)
	if err != nil {
		return "", err
	}
	t.put(areaAlias, i, sealAlias(alias, target))
	return alias, nil
}

// AdminAlias legt einen Alias an ein beliebiges Ziel an (Owner-Key, ohne Konto und Guthaben).
func (db *DB) AdminAlias(ownerKey []byte, target, alias string) (string, error) {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return "", err
	}
	err := db.tx(func(t *txn) (err error) { alias, err = t.putAlias(alias, target); return })
	return alias, err
}

// AdminOff löscht einen Alias (Owner-Key).
func (db *DB) AdminOff(ownerKey []byte, alias string) error {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return err
	}
	return db.DropAlias(alias, "")
}

// AdminRetarget ändert das Ziel eines Alias (Owner-Key).
func (db *DB) AdminRetarget(ownerKey []byte, alias, target string) error {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return err
	}
	if err := validTarget(target); err != nil {
		return err
	}
	return db.tx(func(t *txn) error {
		i, _, ok := db.findAlias(alias)
		if !ok {
			return ErrUnknown
		}
		t.put(areaAlias, i, sealAlias(alias, target))
		return nil
	})
}

// DropAlias löscht einen Alias. Ist want gesetzt, nur wenn das Ziel genau want ist (stop-Adresse).
func (db *DB) DropAlias(alias, want string) error {
	return db.tx(func(t *txn) error {
		i, target, ok := db.findAlias(alias)
		if !ok || (want != "" && !sameAddr(target, want)) {
			return ErrUnknown
		}
		t.free(areaAlias, i)
		return nil
	})
}

func sameAddr(a, b string) bool {
	x, ok1 := normAddr(a)
	y, ok2 := normAddr(b)
	return ok1 && ok2 && x == y
}

// ---------- Konten ----------

// Account ist der entschlüsselte Konto-Satz.
type Account struct {
	ID      [32]byte
	Credits uint32
	Addr    [maxAddr][16]byte // Argon2id der bestätigten Adressen, null = leer
	Labels  [maxDev][4]byte   // Geräte-Etiketten, null = leer
	// Pull: bis zu diesem Tag (seit 1970) bezahlt, und der Ed25519-Schlüssel, an den verschlüsselt wird
	PullUntil uint32
	PullKey   [32]byte // Ed25519, an ihn wird verschlüsselt; null = keiner (Gerät gesperrt)
	PullLabel [4]byte  // Gerät, dem der Pull-Schlüssel gehört
	// Bit i: Labels[i] = Platz seines Schlüssel-Satzes(2) ‖ id[:2] dieses Satzes, revoke löscht ihn gleich mit.
	// Ältere Etiketten sind nur Zufall, ihr Satz geht erst, wenn sich der Schlüssel wieder meldet.
	KeySlot uint8
}

const (
	recKey  = 1
	recAcct = 2
)

func (a *Account) marshal() []byte {
	p := []byte{recAcct}
	p = binary.BigEndian.AppendUint32(p, a.Credits)
	for _, h := range a.Addr {
		p = append(p, h[:]...)
	}
	for _, l := range a.Labels {
		p = append(p, l[:]...)
	}
	p = binary.BigEndian.AppendUint32(p, a.PullUntil)
	p = append(p, a.PullKey[:]...)
	p = append(p, a.PullLabel[:]...)
	return append(p, a.KeySlot)
}

func unmarshalAcct(id [32]byte, p []byte) (*Account, bool) {
	if len(p) < 1+4+maxAddr*16+maxDev*4 || p[0] != recAcct {
		return nil, false
	}
	a := &Account{ID: id, Credits: binary.BigEndian.Uint32(p[1:])}
	o := 5
	for i := range a.Addr {
		copy(a.Addr[i][:], p[o:])
		o += 16
	}
	for i := range a.Labels {
		copy(a.Labels[i][:], p[o:])
		o += 4
	}
	// Ältere Sätze enden hier, der Rest ist Auffüllung mit Nullen
	if len(p) >= o+4+32+4 {
		a.PullUntil = binary.BigEndian.Uint32(p[o:])
		copy(a.PullKey[:], p[o+4:])
		copy(a.PullLabel[:], p[o+36:])
	}
	if len(p) >= o+4+32+4+1 {
		a.KeySlot = p[o+40]
	}
	return a, true
}

// Session ist eine angemeldete SSH-Verbindung: Schlüssel und, falls vorhanden, ihr Konto.
type Session struct {
	Pub   []byte // öffentlicher Schlüssel im Wire-Format
	Acct  [32]byte
	Label [4]byte
	Has   bool
}

// Whoami findet das Konto zu einem Schlüssel. Ein Schlüssel mit gesperrtem Etikett wird dabei gelöscht.
func (db *DB) Whoami(pub []byte) (Session, error) {
	s := Session{Pub: pub}
	db.mu.RLock()
	acct, label, ok := db.keyRec(pub)
	var a *Account
	if ok {
		a, ok = db.account(acct)
	}
	db.mu.RUnlock()
	if !ok {
		return s, nil
	}
	if !a.hasLabel(label) {
		err := db.tx(func(t *txn) error {
			if err := t.dropStaleKey(pub); !errors.Is(err, errHasAccount) {
				return err
			}
			return nil
		})
		return s, err
	}
	s.Acct, s.Label, s.Has = acct, label, true
	return s, nil
}

func (a *Account) hasLabel(l [4]byte) bool {
	for _, x := range a.Labels {
		if x == l && l != [4]byte{} {
			return true
		}
	}
	return false
}

func (db *DB) keyRec(pub []byte) (acct [32]byte, label [4]byte, ok bool) {
	id, k := deriveKey(pub)
	i, ok := db.find(areaAcct, id)
	if !ok {
		return acct, label, false
	}
	p, ok := unseal(db.region(areaAcct, i), id, k)
	if !ok || p[0] != recKey {
		return acct, label, false
	}
	copy(acct[:], p[1:33])
	copy(label[:], p[33:37])
	return acct, label, true
}

func (db *DB) account(acct [32]byte) (*Account, bool) {
	id, k := deriveAcct(acct)
	i, ok := db.find(areaAcct, id)
	if !ok {
		return nil, false
	}
	p, ok := unseal(db.region(areaAcct, i), id, k)
	if !ok {
		return nil, false
	}
	return unmarshalAcct(acct, p)
}

// Account liefert eine Kopie des Kontos.
func (db *DB) Account(acct [32]byte) (*Account, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.account(acct)
}

func (t *txn) putAccount(a *Account) error {
	id, k := deriveAcct(a.ID)
	i, ok := t.db.find(areaAcct, id)
	if !ok {
		var err error
		if i, err = t.db.randomFreeSlot(areaAcct); err != nil {
			return err
		}
	}
	t.put(areaAcct, i, seal(acctLen, id, k, a.marshal()))
	return nil
}

// dropStaleKey löscht den Schlüssel-Satz eines gesperrten Geräts. Hat der Schlüssel ein Konto: errHasAccount.
func (t *txn) dropStaleKey(pub []byte) error {
	id, _ := deriveKey(pub)
	i, ok := t.db.find(areaAcct, id)
	if !ok {
		return nil
	}
	if acct, label, ok := t.db.keyRec(pub); ok {
		if a, ok := t.db.account(acct); ok && a.hasLabel(label) {
			return errHasAccount
		}
	}
	t.free(areaAcct, i)
	return nil
}

// addDevice legt den Schlüssel-Satz an und trägt sein Etikett ins Konto ein (danach putAccount).
// Etikett = Platz des Satzes(2) ‖ id[:2]: So findet revoke den Satz, ohne den Schlüssel zu kennen.
func (t *txn) addDevice(a *Account, pub []byte) error {
	if err := t.dropStaleKey(pub); err != nil {
		return err
	}
	n := slices.Index(a.Labels[:], [4]byte{})
	if n < 0 {
		return errors.New("5 devices already, remove one first: revoke <n>")
	}
	id, k := deriveKey(pub)
	i, err := t.db.randomFreeSlot(areaAcct)
	if err != nil {
		return err
	}
	var l [4]byte
	binary.BigEndian.PutUint16(l[:], uint16(i))
	copy(l[2:], id)
	if l == ([4]byte{}) {
		return ErrNoSpace // null heißt leer; Platz 0 und id[:2] = 0, also 1 zu 2^32: nochmal versuchen
	}
	a.Labels[n] = l
	a.KeySlot |= 1 << n
	p := append([]byte{recKey}, a.ID[:]...)
	t.put(areaAcct, i, seal(acctLen, id, k, append(p, l[:]...)))
	return nil
}

// createAccount legt Konto und Schlüssel-Satz an. Der Schlüssel darf noch kein Konto haben.
func (t *txn) createAccount(pub []byte, credits uint32) (*Account, error) {
	a := &Account{Credits: credits}
	rand.Read(a.ID[:])
	if err := t.addDevice(a, pub); err != nil {
		return nil, err
	}
	if err := t.putAccount(a); err != nil {
		return nil, err
	}
	t.addCredits(int64(credits))
	return a, nil
}

// hashIndex sucht die Adresse unter den bestätigten. Der Hash wird vorher berechnet, außerhalb der Sperre.
func (a *Account) hashIndex(h [16]byte) int {
	for i, x := range a.Addr {
		if x == h && h != [16]byte{} {
			return i
		}
	}
	return -1
}

// NewForAccount legt einen Alias für ein Konto an: Ziel muss bestätigt sein, kostet einen Punkt.
func (db *DB) NewForAccount(acct [32]byte, target string) (string, error) {
	h := addrHash(acct, target)
	var alias string
	err := db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return errNoAccount
		}
		if a.hashIndex(h) < 0 {
			return errNotVerified
		}
		if a.Credits == 0 {
			return ErrNoCredit
		}
		var err error
		if alias, err = t.putAlias("", target); err != nil {
			return err
		}
		a.Credits--
		t.addCredits(-1)
		return t.putAccount(a)
	})
	return alias, err
}

// NewPullForAccount legt einen Pull-Alias an: Pull muss bezahlt sein, kostet einen Punkt.
func (db *DB) NewPullForAccount(acct [32]byte, now time.Time) (string, error) {
	var alias string
	err := db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return errNoAccount
		}
		if int64(a.PullUntil) < now.Unix()/86400 {
			return errNoPull
		}
		if a.Credits == 0 {
			return ErrNoCredit
		}
		var err error
		if alias, err = t.putPullAlias(pullTarget(a.ID)); err != nil {
			return err
		}
		a.Credits--
		t.addCredits(-1)
		return t.putAccount(a)
	})
	return alias, err
}

// OffForAccount löscht einen Alias, wenn sein Ziel eine bestätigte Adresse des Kontos ist.
func (db *DB) OffForAccount(acct [32]byte, alias string) error {
	db.mu.RLock()
	_, target, ok := db.findAlias(alias)
	db.mu.RUnlock()
	if !ok {
		return ErrUnknown
	}
	var h [16]byte
	if !isPull(target) {
		h = addrHash(acct, target)
	}
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok || (isPull(target) && target != pullTarget(a.ID)) || (!isPull(target) && a.hashIndex(h) < 0) {
			return ErrUnknown
		}
		i, now, ok := db.findAlias(alias)
		if !ok || now != target {
			return ErrUnknown
		}
		t.free(areaAlias, i)
		return nil
	})
}

// AddAddress trägt eine bestätigte Adresse ein (nach verify).
func (db *DB) AddAddress(acct [32]byte, addr string) error {
	h := addrHash(acct, addr)
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return errNoAccount
		}
		if a.hashIndex(h) >= 0 {
			return nil
		}
		for i, x := range a.Addr {
			if x == ([16]byte{}) {
				a.Addr[i] = h
				return t.putAccount(a)
			}
		}
		return errors.New("3 addresses confirmed already, remove one first: forget <address>")
	})
}

// Forget entfernt eine bestätigte Adresse.
func (db *DB) Forget(acct [32]byte, addr string) error {
	h := addrHash(acct, addr)
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return errNoAccount
		}
		i := a.hashIndex(h)
		if i < 0 {
			return errNotVerified
		}
		a.Addr[i] = [16]byte{}
		return t.putAccount(a)
	})
}

// LinkKey hängt einen neuen Schlüssel an ein Konto (link <code>).
// issuer ist das Gerät, das den Code ausgegeben hat; ist es inzwischen gesperrt, gilt der Code nicht.
func (db *DB) LinkKey(acct [32]byte, issuer [4]byte, pub []byte) error {
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok || !a.hasLabel(issuer) {
			return errNoAccount
		}
		if err := t.addDevice(a, pub); err != nil {
			return err
		}
		return t.putAccount(a)
	})
}

// Revoke sperrt das n-te Gerät (ab 1). Das letzte bleibt.
func (db *DB) Revoke(acct [32]byte, n int) error {
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return errNoAccount
		}
		left := 0
		for _, l := range a.Labels {
			if l != ([4]byte{}) {
				left++
			}
		}
		if n < 1 || n > maxDev || a.Labels[n-1] == ([4]byte{}) {
			return errors.New("no device with this number, see: keys")
		}
		if left == 1 {
			return errors.New("this is the last device, it stays")
		}
		if a.PullLabel == a.Labels[n-1] {
			// Das gesperrte Gerät hält den Pull-Schlüssel: nichts mehr an ihn verschlüsseln
			a.PullKey, a.PullLabel = [32]byte{}, [4]byte{}
		}
		if l := a.Labels[n-1]; a.KeySlot&(1<<(n-1)) != 0 {
			// Den Schlüssel-Satz gleich mit löschen, sonst bliebe er, bis sich der Schlüssel wieder meldet
			if i := int(binary.BigEndian.Uint16(l[:])); db.used(areaAcct, i) && bytes.Equal(db.region(areaAcct, i)[:2], l[2:]) {
				t.free(areaAcct, i)
			}
			a.KeySlot &^= 1 << (n - 1)
		}
		a.Labels[n-1] = [4]byte{}
		return t.putAccount(a)
	})
}

// AdminAccount legt ein Konto mit bestätigter Adresse und Guthaben direkt an (Owner-Key).
func (db *DB) AdminAccount(ownerKey, pub []byte, addr string, credits uint32) error {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return err
	}
	var acct [32]byte
	err := db.tx(func(t *txn) error {
		a, err := t.createAccount(pub, credits)
		if err != nil {
			return err
		}
		acct = a.ID
		return nil
	})
	if err != nil || addr == "" {
		return err
	}
	return db.AddAddress(acct, addr)
}

// ---------- Gutscheine ----------

// month zählt Monate seit Januar 2026, für die Freigabe alter Gutschein-Plätze.
func month(t time.Time) uint16 {
	return uint16((t.Year()-2026)*12 + int(t.Month()) - 1)
}

func (db *DB) voucherMonth(i int) uint16 {
	return binary.BigEndian.Uint16(db.meta[monthOff+2*i:])
}

// freeOldVouchers gibt Plätze frei, deren Monat mindestens 5 Monate zurückliegt, ohne sie zu öffnen.
// Die Einlösefrist ist 90 Tage, danach kann der Gutschein nie wieder gelten.
// Höchstens maxFree je Vorgang, damit das Journal reicht; der Rest kommt beim nächsten Einlösen dran.
// Monat + 5: Die Einlösefrist (90 Tage, in Blöcken gemessen und bei langsamen Blöcken länger) ist
// sicher vorbei, auch bei Einlösen am Monatsende.
func (t *txn) freeOldVouchers(now time.Time) {
	const maxFree = 16
	m := month(now)
	n := 0
	for i := 0; i < nVouch && n < maxFree; i++ {
		if t.db.used(areaVouch, i) && m >= t.db.voucherMonth(i)+5 {
			t.free(areaVouch, i)
			n++
		}
	}
}

// Redeem schreibt einen Gutschein gut: legt ihn als verbraucht ab und das Guthaben aufs Konto.
// Hat der Schlüssel noch kein Konto, entsteht eins.
func (db *DB) Redeem(pub []byte, voucher string, credits uint32, paid uint64, now time.Time) (*Account, error) {
	return db.redeem(pub, voucher, credits, paid, now, nil)
}

// RedeemPull schreibt einen Pull-Gutschein gut: Guthaben und days Tage Pull. Der Schlüssel der
// Sitzung wird zum Pull-Schlüssel, falls das Konto noch keinen hat; er muss Ed25519 sein.
func (db *DB) RedeemPull(pub []byte, voucher string, credits, days uint32, paid uint64, now time.Time) (*Account, error) {
	edPub, err := pullKeyOf(pub)
	if err != nil {
		return nil, err
	}
	return db.redeem(pub, voucher, credits, paid, now, func(a *Account, label [4]byte) {
		if a.PullKey == ([32]byte{}) {
			a.PullKey, a.PullLabel = edPub, label
		}
		a.PullUntil = max(a.PullUntil, uint32(now.Unix()/86400)) + days
	})
}

// SetPullKey macht den Schlüssel dieses Geräts zum Pull-Schlüssel (pullkey). Neue Pull-Mails werden
// dann an ihn verschlüsselt, die Aliasse bleiben.
func (db *DB) SetPullKey(acct [32]byte, label [4]byte, pub []byte) (*Account, error) {
	edPub, err := pullKeyOf(pub)
	if err != nil {
		return nil, err
	}
	var out *Account
	err = db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return errNoAccount
		}
		if a.PullUntil == 0 {
			return errNoPull
		}
		if !slices.Contains(a.Labels[:], label) || label == ([4]byte{}) {
			return errNoAccount // inzwischen gesperrt
		}
		a.PullKey, a.PullLabel = edPub, label
		out = a
		return t.putAccount(a)
	})
	return out, err
}

// voucherKeys: unter diesen Namen wird ein eingelöster Gutschein als verbraucht vermerkt. Bezahlte
// Gutscheine zusätzlich unter ihrer Zahl-ID: Wer offline zwei Gutscheine mit derselben 8-Byte-ID sucht
// (Geburtstagssuche), bekommt für eine Zahlung trotzdem nur einen.
func voucherKeys(v string) []string {
	if strings.HasPrefix(v, "a-") {
		return []string{v}
	}
	pid := paymentID(v)
	return []string{v, "pid:" + hex.EncodeToString(pid[:])}
}

func (db *DB) redeem(pub []byte, voucher string, credits uint32, paid uint64, now time.Time, extra func(*Account, [4]byte)) (*Account, error) {
	var out *Account
	err := db.tx(func(t *txn) error {
		keys := voucherKeys(voucher)
		for _, k := range keys {
			if id, _ := deriveVoucher(k); db.has(areaVouch, id) {
				return ErrUsed
			}
		}
		t.freeOldVouchers(now)
		for _, k := range keys {
			vid, vk := deriveVoucher(k)
			vi, err := db.randomFreeSlot(areaVouch)
			if err != nil {
				return err
			}
			t.put(areaVouch, vi, seal(vouchLen, vid, vk, binary.BigEndian.AppendUint64(nil, paid)))
			binary.BigEndian.PutUint16(db.meta[monthOff+2*vi:], month(now))
		}
		acct, label, ok := db.keyRec(pub)
		var a *Account
		if ok {
			a, ok = db.account(acct)
		}
		if ok && a.hasLabel(label) {
			a.Credits += credits
			t.addCredits(int64(credits))
		} else {
			var err error
			if a, err = t.createAccount(pub, credits); err != nil {
				return err
			}
			label = a.Labels[0]
		}
		if extra != nil {
			extra(a, label)
		}
		out = a
		return t.putAccount(a)
	})
	return out, err
}

// VoucherUsed sagt, ob ein Gutschein schon eingelöst ist.
func (db *DB) VoucherUsed(voucher string) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	for _, k := range voucherKeys(voucher) {
		if id, _ := deriveVoucher(k); db.has(areaVouch, id) {
			return true
		}
	}
	return false
}

func (db *DB) has(a area, id []byte) bool {
	_, ok := db.find(a, id)
	return ok
}

// CanSell sagt, ob noch verkauft wird: offenes Guthaben plus belegte Aliasse unter 80 % der Plätze.
func (db *DB) CanSell(credits int) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.credits()+uint64(db.count(areaAlias))+uint64(credits) < nAliases*8/10
}

// Stats für den Admin: belegte Plätze und offenes Guthaben.
func (db *DB) Stats() (aliases, accts, vouchers int, credits uint64) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.count(areaAlias), db.count(areaAcct), db.count(areaVouch), db.credits()
}

var (
	errHasAccount  = errors.New("this key already has an account")
	errNoAccount   = errors.New("no account yet, redeem a voucher first")
	errNotVerified = errors.New("this address is not confirmed yet, run: verify")
)

// ---------- Umstellung von v1 ----------

// MigrateV1 übernimmt alle Sätze aus aliases.bin (v1) auf zufällige Plätze. Die Sätze bleiben, wie sie sind;
// sie öffnen sich weiter mit der v1-Ableitung. Danach wird aliases.bin mit Zufall überschrieben und gelöscht.
func (db *DB) MigrateV1(ownerKey []byte) (int, error) {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return 0, err
	}
	old, err := loadTable(db.dir)
	if err != nil {
		return 0, err
	}
	bm, err := old.openBitmap(ownerKey)
	if err != nil {
		return 0, err
	}
	// In kleinen Vorgängen, damit das Journal reicht. Schon übernommene werden übersprungen,
	// ein abgebrochener Lauf lässt sich also einfach wiederholen; aliases.bin bleibt bis zum Schluss.
	var todo []int
	for i := 0; i < slotCount; i++ {
		if bit(bm, i) {
			todo = append(todo, i)
		}
	}
	n := 0
	for len(todo) > 0 {
		batch := todo[:min(len(todo), 8)]
		todo = todo[len(batch):]
		err = db.tx(func(t *txn) error {
			for _, i := range batch {
				rec := append([]byte(nil), old.slot(i)...)
				if _, ok := db.find(areaAlias, rec[:idLen]); ok {
					continue
				}
				j, err := db.randomFreeSlot(areaAlias)
				if err != nil {
					return err
				}
				t.put(areaAlias, j, rec)
				n++
			}
			return nil
		})
		if err != nil {
			return n, err
		}
	}
	p := filepath.Join(db.dir, dataFile)
	r := make([]byte, fileLen)
	rand.Read(r)
	os.WriteFile(p, r, 0o600)
	return n, os.Remove(p)
}
