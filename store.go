package main

// Die Alias-Tabelle. Eine Datei fester Größe, die außer dem Besitzer niemand lesen kann.
//
//	Datei  = Kopf ‖ 4096 × Datensatz
//	Kopf   = "MCOVER01" ‖ Nonce(24) ‖ XChaCha20-Poly1305(ownerKey, Belegungsbitmap 512 Byte)
//	Satz   = id(32) ‖ Nonce(24) ‖ XChaCha20-Poly1305(k, len ‖ Ziel ‖ 0…, AD = id)  = 328 Byte
//
//	a   = Local-Part des Alias, 26 Zeichen Base32 (130 Bit Zufall)
//	id  = HKDF-SHA256(a, salt "mailcover-v1", info "id")
//	k   = HKDF-SHA256(a, salt "mailcover-v1", info "key")
//
// Freie Plätze sind echter Zufall und von belegten nicht zu unterscheiden. Welche Plätze
// belegt sind, steht nur in der Bitmap, und die kann nur der Besitzer mit seinem Owner-Key
// öffnen. Der Server braucht sie nicht: zum Weiterleiten genügt der Alias selbst.

import (
	"bytes"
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
	magic     = "MCOVER01"
	headerLen = len(magic) + nonceLen + bitmapLen + tagLen // 560
	fileLen   = headerLen + slotCount*recLen
	dataFile  = "aliases.bin"
	salt      = "mailcover-v1"
)

var (
	b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

	ErrUnknown  = errors.New("unbekannter Alias")
	ErrFull     = errors.New("alle 4096 Plätze sind belegt")
	ErrOwnerKey = errors.New("Owner-Key ist falsch")
	ErrExists   = errors.New("Alias ist schon eingetragen")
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
}

func parseTable(data []byte) (*Table, error) {
	if len(data) != fileLen || string(data[:len(magic)]) != magic {
		return nil, errors.New("Datei ist keine mailcover-Tabelle")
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

// ---------- Belegungsbitmap (nur mit Owner-Key) ----------

func bitmapAEAD(ownerKey []byte) (cipherAEAD, error) {
	if len(ownerKey) != 32 {
		return nil, errors.New("Owner-Key muss 32 Byte (base64) lang sein")
	}
	k, _ := hkdf.Key(sha256.New, ownerKey, []byte(salt), "bitmap", chacha20poly1305.KeySize)
	return chacha20poly1305.NewX(k)
}

type cipherAEAD interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

func (t *Table) openBitmap(ownerKey []byte) ([]byte, error) {
	aead, err := bitmapAEAD(ownerKey)
	if err != nil {
		return nil, err
	}
	h := t.data[len(magic):headerLen]
	bm, err := aead.Open(nil, h[:nonceLen], h[nonceLen:], []byte(magic))
	if err != nil {
		return nil, ErrOwnerKey
	}
	return bm, nil
}

func (t *Table) sealBitmap(ownerKey, bm []byte) error {
	aead, err := bitmapAEAD(ownerKey)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	h := aead.Seal(nonce, nonce, bm, []byte(magic))
	copy(t.data[len(magic):headerLen], h)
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
	rand.Read(data[headerLen:])
	t := &Table{data: data}
	if err := t.sealBitmap(ownerKey, make([]byte, bitmapLen)); err != nil {
		return nil, err
	}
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
	return alias, t.sealBitmap(ownerKey, bm)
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
	return t.sealBitmap(ownerKey, bm)
}

// Retarget ändert das Ziel eines bestehenden Alias.
func (t *Table) Retarget(alias, target string) error {
	if err := validTarget(target); err != nil {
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
