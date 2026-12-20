package store

// The alias table. A fixed-size file that nobody but the owner can read.
//
//	File   = Header ‖ 4096 × Record
//	Header = "MCOVER02" ‖ 8 × owner slot ‖ Nonce(24) ‖ XChaCha20-Poly1305(dk, bitmap 512 bytes ‖ owner mask 1 byte)
//	Owner  = Nonce(24) ‖ XChaCha20-Poly1305(HKDF(ownerKey, "owner"), dk, AD = Magic ‖ slot number)  = 72 bytes
//	Record = id(32) ‖ Nonce(24) ‖ XChaCha20-Poly1305(k, len ‖ target ‖ 0…, AD = id)  = 328 bytes
//
//	a   = local part of the alias, 26 Base32 characters (130 random bits)
//	id  = HKDF-SHA256(a, salt "mailcover-v1", info "id")
//	k   = HKDF-SHA256(a, salt "mailcover-v1", info "key")
//
// Free slots are real random data and cannot be told apart from used ones. Which slots
// are used is recorded only in the bitmap. The bitmap is encrypted with a random data key dk,
// and dk sits in up to 8 owner slots, wrapped once per owner key.
// Empty owner slots are random as well, so the number of owners is not visible.
// The server needs none of this: the alias itself is enough for forwarding.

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
	B32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

	ErrUnknown  = errors.New("unknown alias")
	ErrFull     = errors.New("all 4096 slots are in use")
	ErrOwnerKey = errors.New("wrong owner key")
	ErrExists   = errors.New("this alias already exists")
	ErrOwners   = errors.New("all 8 owner slots are in use")
)

// ---------- Derivation and encryption ----------

func derive(alias string) (id, k []byte) {
	a := []byte(alias)
	id, _ = hkdf.Key(sha256.New, a, []byte(salt), "id", idLen)
	k, _ = hkdf.Key(sha256.New, a, []byte(salt), "key", chacha20poly1305.KeySize)
	return id, k
}

// NormalizeAlias takes "abc…@domain" or "abc…" and returns the local part if it is valid.
func NormalizeAlias(s string) (string, bool) {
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

func NewAliasLocal() string {
	b := make([]byte, 17) // 136 bits, 130 of them are used
	rand.Read(b)
	return B32.EncodeToString(b)[:aliasLen]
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
		return fmt.Errorf("invalid target address: %q", t)
	}
	return nil
}

// ---------- Table in RAM ----------

type Table struct {
	data  []byte
	index map[[idLen]byte]int
	dk    []byte // data key of the bitmap, set only after openBitmap
}

func parseTable(data []byte) (*Table, error) {
	if len(data) != fileLen || string(data[:len(magic)]) != magic {
		return nil, errors.New("not a mailcover table")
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

// Lookup returns the target of an alias. Only the alias itself is needed.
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

// ---------- Usage bitmap and owner slots (owner key only) ----------

func ownerAEAD(ownerKey []byte) (cipher.AEAD, error) {
	if len(ownerKey) != 32 {
		return nil, errors.New("owner key must be 32 bytes (base64)")
	}
	k, _ := hkdf.Key(sha256.New, ownerKey, []byte(salt), "owner", chacha20poly1305.KeySize)
	return chacha20poly1305.NewX(k)
}

func (t *Table) ownerSlot(i int) []byte {
	off := len(magic) + i*ownerLen
	return t.data[off : off+ownerLen]
}

func ownerAD(i int) []byte { return append([]byte(magic), byte(i)) }

// wrapOwner stores dk, encrypted with ownerKey, in owner slot i.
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

// openBitmap finds the owner slot that matches ownerKey and returns bitmap ‖ owner mask.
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
			continue // slot was removed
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

// AddOwner generates another random owner key and returns it with its slot number.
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

// RemoveOwner overwrites owner slot i with random data. The last owner cannot be removed.
func (t *Table) RemoveOwner(ownerKey []byte, i int) error {
	bm, err := t.openBitmap(ownerKey)
	if err != nil {
		return err
	}
	if i < 0 || i >= owners || bm[bitmapLen]&(1<<i) == 0 {
		return fmt.Errorf("owner slot %d is not in use", i)
	}
	if bm[bitmapLen] == 1<<i {
		return errors.New("this is the last owner, it stays")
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

// ---------- Changes (CLI only, with file lock) ----------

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
	bm[bitmapLen] = 1 // owner slot 0 in use
	t.sealBitmap(bm)
	return data, nil
}

// update locks the file, loads it, applies fn and replaces it atomically.
func update(dir string, fn func(t *Table) error) error {
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	// leftovers of an aborted write are full copies of the table: remove them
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

// NewAlias puts an alias in a random free slot. If alias is empty, a random one is generated.
// Passing an existing alias is for restoring, e.g. on a new VM.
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
		for alias = NewAliasLocal(); taken(alias); alias = NewAliasLocal() {
		}
	} else if taken(alias) {
		return "", ErrExists
	}
	t.setSlot(i, sealRecord(alias, strings.TrimSpace(target)))
	setBit(bm, i, true)
	t.sealBitmap(bm)
	return alias, nil
}

// Off deletes an alias: the slot is overwritten with random data and becomes free again.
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

// Retarget changes the target of an existing alias.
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

func ParseOwnerKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("MAILCOVER_OWNER_KEY is missing")
	}
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, errors.New("MAILCOVER_OWNER_KEY is not a 32-byte key in base64")
	}
	return k, nil
}
