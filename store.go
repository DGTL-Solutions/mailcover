package main

// Die Alias-Tabelle. Eine Datei fester Größe, die außer dem Besitzer niemand lesen kann.
//
//	Datei  = Kopf ‖ 4096 × Datensatz
//	Kopf   = "MCOVER02" ‖ 8 × Owner-Platz ‖ Nonce(24) ‖ XChaCha20-Poly1305(dk, Bitmap 512 Byte ‖ Owner-Maske 1 Byte)
//	Owner  = Nonce(24) ‖ XChaCha20-Poly1305(HKDF(ownerKey, "owner"), dk, AD = Magic ‖ Platznummer)  = 72 Byte
//	Satz   = id(32) ‖ Nonce(24) ‖ XChaCha20-Poly1305(k, len ‖ Ziel ‖ 0…, AD = id)  = 328 Byte
//
//	a   = Local-Part des Alias, 26 Zeichen Base32 (130 Bit Zufall)
//	id  = HKDF-SHA256(a, salt "mailcover-v1", info "id")
//	k   = HKDF-SHA256(a, salt "mailcover-v1", info "key")
//
// Freie Plätze sind echter Zufall und von belegten nicht zu unterscheiden. Welche Plätze
// belegt sind, steht nur in der Bitmap. Die ist mit einem zufälligen Datenschlüssel dk
// verschlüsselt, und dk liegt in bis zu 8 Owner-Plätzen, je einmal pro Owner-Key verpackt.
// Leere Owner-Plätze sind ebenfalls Zufall, die Zahl der Besitzer sieht man also nicht.
// Der Server braucht das alles nicht: zum Weiterleiten genügt der Alias selbst.

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	aliasLen  = 26
	slotCount = 4096
	idLen     = 32
	nonceLen  = chacha20poly1305.NonceSizeX // 24
	tagLen    = chacha20poly1305.Overhead   // 16
	ptLen     = 256
	recLen    = idLen + nonceLen + ptLen + tagLen // 328
	bitmapLen = slotCount / 8                     // 512
	owners    = 8
	ownerLen  = nonceLen + 32 + tagLen // 72
	magic     = "MCOVER02"
	bmOff     = len(magic) + owners*ownerLen              // 584
	headerLen = bmOff + nonceLen + bitmapLen + 1 + tagLen // 1137
	fileLen   = headerLen + slotCount*recLen
	dataFile  = "aliases.bin"
	salt      = "mailcover-v1"
)

var (
	b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

	ErrUnknown  = errors.New("unbekannter Alias")
	ErrFull     = errors.New("alle 4096 Plätze sind belegt")
	ErrOwnerKey = errors.New("falscher Owner-Key")
	ErrExists   = errors.New("dieser Alias ist schon eingetragen")
	ErrOwners   = errors.New("alle 8 Owner-Plätze sind belegt")
)

// ---------- Ableitung und Verschlüsselung ----------

func derive(alias string) (id, k []byte) {
	a := []byte(alias)
	id, _ = hkdf.Key(sha256.New, a, []byte(salt), "id", idLen)
	k, _ = hkdf.Key(sha256.New, a, []byte(salt), "key", chacha20poly1305.KeySize)
	return id, k
}

// normalizeAlias nimmt "abc…@domain" oder "abc…" und liefert den Local-Part, wenn er gültig ist.
func normalizeAlias(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	if len(s) != aliasLen {
		return "", false
	}
	for _, c := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz234567", c) {
			return "", false
		}
	}
	return s, true
}

func newAliasLocal() string {
	b := make([]byte, 17) // 136 Bit, davon werden 130 genutzt
	rand.Read(b)
	return b32.EncodeToString(b)[:aliasLen]
}

func sealRecord(alias, target string) []byte {
	id, k := derive(alias)
	pt := make([]byte, ptLen)
	pt[0] = byte(len(target))
	copy(pt[1:], target)
	aead, _ := chacha20poly1305.NewX(k)
	rec := make([]byte, 0, recLen)
	rec = append(rec, id...)
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	rec = append(rec, nonce...)
	return aead.Seal(rec, nonce, pt, id)
}

func openRecord(rec []byte, id, k []byte) (string, bool) {
	if !bytes.Equal(rec[:idLen], id) {
		return "", false
	}
	aead, _ := chacha20poly1305.NewX(k)
	nonce := rec[idLen : idLen+nonceLen]
	pt, err := aead.Open(nil, nonce, rec[idLen+nonceLen:], id)
	if err != nil || int(pt[0]) > ptLen-1 {
		return "", false
	}
	t := string(pt[1 : 1+int(pt[0])])
	clear(pt)
	return t, true
}

func validTarget(t string) error {
	t = strings.TrimSpace(t)
	at := strings.LastIndexByte(t, '@')
	if at < 1 || at == len(t)-1 || len(t) > 254 || strings.ContainsAny(t, " <>\r\n\t,;\"") {
		return fmt.Errorf("ungültige Zieladresse: %q", t)
	}
	return nil
}

// ---------- Tabelle im RAM ----------

type Table struct {
	data  []byte
	index map[[idLen]byte]int
	dk    []byte // Datenschlüssel der Bitmap, nur nach openBitmap gesetzt
}

func parseTable(data []byte) (*Table, error) {
	if len(data) != fileLen || string(data[:len(magic)]) != magic {
		return nil, errors.New("keine mailcover-Tabelle")
	}
	t := &Table{data: data, index: make(map[[idLen]byte]int, slotCount)}
	for i := 0; i < slotCount; i++ {
		var id [idLen]byte
		copy(id[:], t.slot(i)[:idLen])
		t.index[id] = i
	}
	return t, nil
}

func loadTable(dir string) (*Table, error) {
	data, err := os.ReadFile(filepath.Join(dir, dataFile))
	if err != nil {
		return nil, err
	}
	return parseTable(data)
}

func (t *Table) slot(i int) []byte {
	off := headerLen + i*recLen
	return t.data[off : off+recLen]
}

// Lookup liefert das Ziel eines Alias. Gebraucht wird nur der Alias selbst.
func (t *Table) Lookup(alias string) (string, bool) {
	_, target, ok := t.find(alias)
	return target, ok
}

func (t *Table) find(alias string) (int, string, bool) {
	id, k := derive(alias)
	defer clear(k)
	i, ok := t.index[[idLen]byte(id)]
	if !ok {
		return 0, "", false
	}
	target, ok := openRecord(t.slot(i), id, k)
	return i, target, ok
}

// ---------- Belegungsbitmap und Owner-Plätze (nur mit Owner-Key) ----------

func ownerAEAD(ownerKey []byte) (cipher.AEAD, error) {
	if len(ownerKey) != 32 {
		return nil, errors.New("Owner-Key muss 32 Byte (base64) lang sein")
	}
	k, _ := hkdf.Key(sha256.New, ownerKey, []byte(salt), "owner", chacha20poly1305.KeySize)
	return chacha20poly1305.NewX(k)
}

func (t *Table) ownerSlot(i int) []byte {
	off := len(magic) + i*ownerLen
	return t.data[off : off+ownerLen]
}

func ownerAD(i int) []byte { return append([]byte(magic), byte(i)) }

// wrapOwner legt dk verschlüsselt mit ownerKey in Owner-Platz i.
func (t *Table) wrapOwner(i int, ownerKey []byte) error {
	aead, err := ownerAEAD(ownerKey)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	copy(t.ownerSlot(i), aead.Seal(nonce, nonce, t.dk, ownerAD(i)))
	return nil
}

// openBitmap sucht den Owner-Platz, der zu ownerKey passt, und liefert Bitmap ‖ Owner-Maske.
func (t *Table) openBitmap(ownerKey []byte) ([]byte, error) {
	aead, err := ownerAEAD(ownerKey)
	if err != nil {
		return nil, err
	}
	for i := 0; i < owners; i++ {
		o := t.ownerSlot(i)
		dk, err := aead.Open(nil, o[:nonceLen], o[nonceLen:], ownerAD(i))
		if err != nil {
			continue
		}
		bmAEAD, _ := chacha20poly1305.NewX(dk)
		h := t.data[bmOff:headerLen]
		bm, err := bmAEAD.Open(nil, h[:nonceLen], h[nonceLen:], []byte(magic))
		if err != nil || bm[bitmapLen]&(1<<i) == 0 {
			continue // Platz wurde entfernt
		}
		t.dk = dk
		return bm, nil
	}
	return nil, ErrOwnerKey
}

func (t *Table) sealBitmap(bm []byte) {
	aead, _ := chacha20poly1305.NewX(t.dk)
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	copy(t.data[bmOff:headerLen], aead.Seal(nonce, nonce, bm, []byte(magic)))
}

// AddOwner würfelt einen weiteren Owner-Key und gibt ihn mit seiner Platznummer zurück.
func (t *Table) AddOwner(ownerKey []byte) ([]byte, int, error) {
	bm, err := t.openBitmap(ownerKey)
	if err != nil {
		return nil, 0, err
	}
	for i := 0; i < owners; i++ {
		if bm[bitmapLen]&(1<<i) == 0 {
			nk := make([]byte, 32)
			rand.Read(nk)
			if err := t.wrapOwner(i, nk); err != nil {
				return nil, 0, err
			}
			bm[bitmapLen] |= 1 << i
			t.sealBitmap(bm)
			return nk, i, nil
		}
	}
	return nil, 0, ErrOwners
}

// RemoveOwner überschreibt Owner-Platz i mit Zufall. Der letzte Owner lässt sich nicht entfernen.
func (t *Table) RemoveOwner(ownerKey []byte, i int) error {
	bm, err := t.openBitmap(ownerKey)
	if err != nil {
		return err
	}
	if i < 0 || i >= owners || bm[bitmapLen]&(1<<i) == 0 {
		return fmt.Errorf("Owner-Platz %d ist nicht belegt", i)
	}
	if bm[bitmapLen] == 1<<i {
		return errors.New("das ist der letzte Owner, er bleibt")
	}
	rand.Read(t.ownerSlot(i))
	bm[bitmapLen] &^= 1 << i
	t.sealBitmap(bm)
	return nil
}

func bit(bm []byte, i int) bool { return bm[i/8]&(1<<(i%8)) != 0 }
func setBit(bm []byte, i int, v bool) {
	if v {
		bm[i/8] |= 1 << (i % 8)
	} else {
		bm[i/8] &^= 1 << (i % 8)
	}
}

func (t *Table) setSlot(i int, rec []byte) {
	var old [idLen]byte
	copy(old[:], t.slot(i)[:idLen])
	delete(t.index, old)
	copy(t.slot(i), rec)
	var id [idLen]byte
	copy(id[:], rec[:idLen])
	t.index[id] = i
}

func (t *Table) randomizeSlot(i int) {
	r := make([]byte, recLen)
	rand.Read(r)
	t.setSlot(i, r)
}

// ---------- Änderungen (nur über die CLI, mit Dateisperre) ----------

func newTableData(ownerKey []byte) ([]byte, error) {
	data := make([]byte, fileLen)
	copy(data, magic)
	rand.Read(data[len(magic):])
	t := &Table{data: data, dk: make([]byte, 32)}
	rand.Read(t.dk)
	if err := t.wrapOwner(0, ownerKey); err != nil {
		return nil, err
	}
	bm := make([]byte, bitmapLen+1)
	bm[bitmapLen] = 1 // Owner-Platz 0 belegt
	t.sealBitmap(bm)
	return data, nil
}

// update sperrt die Datei, lädt sie, wendet fn an und ersetzt sie atomar.
func update(dir string, fn func(t *Table) error) error {
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	// Reste eines abgebrochenen Schreibvorgangs sind volle Kopien der Tabelle: weg damit
	if old, _ := filepath.Glob(filepath.Join(dir, ".aliases-*")); len(old) > 0 {
		for _, f := range old {
			os.Remove(f)
		}
	}
	t, err := loadTable(dir)
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		return err
	}
	return writeAtomic(dir, t.data)
}

func writeAtomic(dir string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".aliases-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, dataFile)); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func randomFree(bm []byte) (int, error) {
	free := make([]int, 0, slotCount)
	for i := 0; i < slotCount; i++ {
		if !bit(bm, i) {
			free = append(free, i)
		}
	}
	if len(free) == 0 {
		return 0, ErrFull
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(free))))
	return free[n.Int64()], nil
}

// NewAlias legt einen Alias auf einen zufälligen freien Platz. Ist alias leer, wird einer gewürfelt.
// Einen vorhandenen Alias anzugeben dient der Wiederherstellung, z. B. auf einer neuen VM.
func (t *Table) NewAlias(ownerKey []byte, target, alias string) (string, error) {
	if err := validTarget(target); err != nil {
		return "", err
	}
	bm, err := t.openBitmap(ownerKey)
	if err != nil {
		return "", err
	}
	i, err := randomFree(bm)
	if err != nil {
		return "", err
	}
	taken := func(a string) bool {
		id, _ := derive(a)
		_, ok := t.index[[idLen]byte(id)]
		return ok
	}
	if alias == "" {
		for alias = newAliasLocal(); taken(alias); alias = newAliasLocal() {
		}
	} else if taken(alias) {
		return "", ErrExists
	}
	t.setSlot(i, sealRecord(alias, strings.TrimSpace(target)))
	setBit(bm, i, true)
	t.sealBitmap(bm)
	return alias, nil
}

// Off löscht einen Alias: Der Platz wird mit Zufall überschrieben und wieder frei.
func (t *Table) Off(ownerKey []byte, alias string) error {
	bm, err := t.openBitmap(ownerKey)
	if err != nil {
		return err
	}
	i, _, ok := t.find(alias)
	if !ok {
		return ErrUnknown
	}
	t.randomizeSlot(i)
	setBit(bm, i, false)
	t.sealBitmap(bm)
	return nil
}

// Retarget ändert das Ziel eines bestehenden Alias.
func (t *Table) Retarget(ownerKey []byte, alias, target string) error {
	if err := validTarget(target); err != nil {
		return err
	}
	if _, err := t.openBitmap(ownerKey); err != nil {
		return err
	}
	i, _, ok := t.find(alias)
	if !ok {
		return ErrUnknown
	}
	t.setSlot(i, sealRecord(alias, strings.TrimSpace(target)))
	return nil
}

func parseOwnerKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("MAILCOVER_OWNER_KEY fehlt")
	}
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, errors.New("MAILCOVER_OWNER_KEY ist kein 32-Byte-Schlüssel in base64")
	}
	return k, nil
}
