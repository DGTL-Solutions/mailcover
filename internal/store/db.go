// Package store holds the encrypted data file (mailcover.bin): aliases, accounts and vouchers.
package store

// Storage from v2 on: a fixed-size file with three areas and a journal.
//
//	File   = Header ‖ Journal ‖ Aliases ‖ Accounts ‖ Vouchers
//	Header = "MCOVER03" ‖ Generation(8) ‖ 8 × owner slot(72) ‖ Nonce(24) ‖ XChaCha20-Poly1305(dk, Meta, AD = Magic)
//	Meta   = bitmap aliases ‖ bitmap accounts ‖ bitmap vouchers ‖ month per voucher(2) ‖ owner mask(1) ‖ outstanding credits(8)
//	Record = id(32) ‖ Nonce(24) ‖ XChaCha20-Poly1305(k, plaintext, AD = id)
//
// A record opens only with what id and k are derived from: alias, public SSH key,
// account ID or voucher. Free slots are random. dk protects only the usage and the sum of
// outstanding credits; it is stored in the file dk in the data directory and in the owner slots.
//
// Writes happen in place: first all changes go to the journal, then to their places, then the
// journal is overwritten with random data. A crash in between is replayed on the next open.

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

	"github.com/DGTL-Solutions/mailcover/internal/dkim"
)

const (
	magic3 = "MCOVER03"
	salt2  = "mailcover-v2"
	DBFile = "mailcover.bin"
	dkFile = "dk"
	// The alias area can grow (Grow) in steps of MinAliases. Accounts and vouchers are fixed: key records
	// store their slot number in two bytes.
	MinAliases  = 1 << 16
	MaxAliases  = 1 << 20
	NumAccts    = 1 << 16
	NumVouchers = 1 << 16
	acctLen     = 192
	vouchLen    = 80

	acctPt  = acctLen - idLen - nonceLen - tagLen  // 120
	vouchPt = vouchLen - idLen - nonceLen - tagLen // 8
	MaxAddr = 3
	MaxDev  = 5
)

// Areas in the file and in the meta bitmap.
type area struct {
	off, n, size, bm int
}

const (
	ownOff3 = len(magic3) + 8
	metaOff = ownOff3 + owners*ownerLen
)

// layout is where everything lies in a file with n alias slots. The file length alone tells n.
type layout struct {
	metaLen, head3Len, jrnOff, jrnLen, size int
	monthOff, ownerMaskOff, creditOff       int
	alias, acct, vouch                      area
}

func layoutFor(n int) layout {
	var l layout
	bms := n/8 + NumAccts/8 + NumVouchers/8
	l.monthOff = bms
	l.ownerMaskOff = l.monthOff + NumVouchers*2
	l.creditOff = l.ownerMaskOff + 1
	l.metaLen = l.creditOff + 8
	l.head3Len = metaOff + nonceLen + l.metaLen + tagLen
	l.jrnOff = l.head3Len
	l.jrnLen = 4 + 2 + l.metaLen + 4*(12+acctLen) + 2*(12+recLen) + 12*8 + 32 + 4096
	aliasOff := l.jrnOff + l.jrnLen
	acctOff := aliasOff + n*recLen
	vouchOff := acctOff + NumAccts*acctLen
	l.size = vouchOff + NumVouchers*vouchLen
	l.alias = area{aliasOff, n, recLen, 0}
	l.acct = area{acctOff, NumAccts, acctLen, n / 8}
	l.vouch = area{vouchOff, NumVouchers, vouchLen, n/8 + NumAccts/8}
	return l
}

// layoutOf finds the layout that belongs to a file of this length.
func layoutOf(size int64) (layout, error) {
	for n := MinAliases; n <= MaxAliases; n += MinAliases {
		if l := layoutFor(n); int64(l.size) == size {
			return l, nil
		}
	}
	return layout{}, errors.New("not a mailcover file")
}

// DB3Len is the size of a new file.
var DB3Len = layoutFor(MinAliases).size

var (
	ErrNoPull   = errors.New("pull is not active on this account: buy pull")
	ErrNoCredit = errors.New("no credits left, buy more: buy 100")
	ErrNoSpace  = errors.New("no free slots right now, please try again later")
	ErrUsed     = errors.New("this voucher was already redeemed")
)

// ---------- Derivations ----------

func kdf(secret []byte, info string, n int) []byte {
	k, _ := hkdf.Key(sha256.New, secret, []byte(salt2), "mailcover/v2/"+info, n)
	return k
}

func deriveAlias2(alias string) (id, k []byte) {
	return kdf([]byte(alias), "alias-id", idLen), kdf([]byte(alias), "alias-key", 32)
}

// Key record: from the public SSH key in wire format.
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

// argonSem limits Argon2id to 2 concurrent computations of 64 MiB each.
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

// ---------- File in RAM ----------

type DB struct {
	mu  sync.RWMutex
	Dir string
	f   *os.File
	layout
	data  []byte
	dk    []byte
	meta  []byte
	gen   uint64
	stale bool // journal written, but in-place write not certain: reload before the next operation
	idx   [3]map[[idLen]byte]int32
}

func (db *DB) region(a area, i int) []byte {
	o := a.off + i*a.size
	return db.data[o : o+a.size]
}

func (db *DB) used(a area, i int) bool { return bit(db.meta[a.bm:], i) }

func (db *DB) areaIdx(a area) map[[idLen]byte]int32 {
	switch a.off {
	case db.alias.off:
		return db.idx[0]
	case db.acct.off:
		return db.idx[1]
	}
	return db.idx[2]
}

// find looks for a used record with this id.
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

func (db *DB) credits() uint64 { return binary.BigEndian.Uint64(db.meta[db.creditOff:]) }

// OpenDB opens the file, replays a pending journal and reads everything into memory.
func OpenDB(dir string) (*DB, error) {
	dk, err := os.ReadFile(filepath.Join(dir, dkFile))
	if err != nil {
		return nil, fmt.Errorf("dk missing: %w", err)
	}
	if len(dk) != 32 {
		return nil, errors.New("dk is corrupt")
	}
	f, err := os.OpenFile(filepath.Join(dir, DBFile), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	db := &DB{Dir: dir, f: f, dk: dk}
	err = db.locked(func() error { return db.load() })
	if err != nil {
		f.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) Close() error { return db.f.Close() }

// locked holds the file lock so that server and CLI never write at the same time.
func (db *DB) locked(fn func() error) error {
	lock, err := os.OpenFile(filepath.Join(db.Dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return fn()
}

// load rereads the whole file. Call only while holding the lock.
func (db *DB) load() error {
	fi, err := db.f.Stat()
	if err != nil {
		return err
	}
	l, err := layoutOf(fi.Size())
	if err != nil {
		return err
	}
	db.layout = l
	if err := db.replay(); err != nil {
		return err
	}
	data := make([]byte, l.size)
	if _, err := db.f.ReadAt(data, 0); err != nil {
		return fmt.Errorf("not a mailcover file: %w", err)
	}
	if string(data[:len(magic3)]) != magic3 {
		return errors.New("not a mailcover file")
	}
	aead, _ := chacha20poly1305.NewX(db.dk)
	h := data[metaOff:l.head3Len]
	meta, err := aead.Open(nil, h[:nonceLen], h[nonceLen:], []byte(magic3))
	if err != nil {
		return errors.New("dk does not match the file")
	}
	db.data, db.meta = data, meta
	db.gen = binary.BigEndian.Uint64(data[len(magic3):])
	for n, a := range []area{db.alias, db.acct, db.vouch} {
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

// Refresh reloads if another process has written or has replaced the file (Grow).
func (db *DB) Refresh() error {
	same, err := db.unchanged()
	if err != nil || same {
		return err
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.locked(func() error {
		if _, err := db.reopen(); err != nil {
			return err
		}
		if err := db.load(); err != nil {
			return err
		}
		db.stale = false
		return nil
	})
}

func (db *DB) unchanged() (bool, error) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if replaced, err := db.replaced(); err != nil || replaced || db.stale {
		return false, err
	}
	var g [8]byte
	if _, err := db.f.ReadAt(g[:], int64(len(magic3))); err != nil {
		return false, err
	}
	pending, err := db.journalPending()
	return err == nil && !pending && binary.BigEndian.Uint64(g[:]) == db.gen, err
}

// replaced reports whether the path now names another file than the open one.
func (db *DB) replaced() (bool, error) {
	open, err := db.f.Stat()
	if err != nil {
		return false, err
	}
	now, err := os.Stat(filepath.Join(db.Dir, DBFile))
	if err != nil {
		return false, err
	}
	return !os.SameFile(open, now), nil
}

// reopen switches to the file now at the path. Call only with db.mu held for writing.
func (db *DB) reopen() (bool, error) {
	replaced, err := db.replaced()
	if err != nil || !replaced {
		return false, err
	}
	f, err := os.OpenFile(filepath.Join(db.Dir, DBFile), os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	db.f.Close()
	db.f, db.stale = f, true
	return true, nil
}

// Capacity is the number of alias slots.
func (db *DB) Capacity() int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.alias.n
}

// Grow enlarges the alias area to n slots, while the server keeps running. Every record keeps its slot
// number. The new file is written next to the old one and renamed over it, so a crash leaves either one.
func (db *DB) Grow(n int) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.locked(func() error {
		if _, err := db.reopen(); err != nil {
			return err
		}
		if err := db.load(); err != nil {
			return err
		}
		db.stale = false
		old := db.layout
		if n <= old.alias.n || n > MaxAliases || n%MinAliases != 0 {
			return fmt.Errorf("slots must be a multiple of %d, above %d and at most %d", MinAliases, old.alias.n, MaxAliases)
		}
		l := layoutFor(n)
		data := make([]byte, l.size)
		rand.Read(data)
		copy(data, db.data[:metaOff]) // magic, generation, owner slots
		binary.BigEndian.PutUint64(data[len(magic3):], db.gen+1)
		meta := make([]byte, l.metaLen)
		for _, a := range [][2]area{{old.alias, l.alias}, {old.acct, l.acct}, {old.vouch, l.vouch}} {
			from, to := a[0], a[1]
			copy(meta[to.bm:], db.meta[from.bm:from.bm+from.n/8])
			copy(data[to.off:], db.data[from.off:from.off+from.n*from.size])
		}
		copy(meta[l.monthOff:], db.meta[old.monthOff:]) // months, owner mask, credits
		aead, _ := chacha20poly1305.NewX(db.dk)
		h := data[metaOff:l.head3Len]
		aead.Seal(h[nonceLen:nonceLen], h[:nonceLen], meta, []byte(magic3))
		if err := db.replaceFile(data); err != nil {
			return err
		}
		if _, err := db.reopen(); err != nil {
			return err
		}
		if err := db.load(); err != nil {
			return err
		}
		db.stale = false
		return nil
	})
}

// replaceFile writes data durably over the file, keeping its owner and mode.
func (db *DB) replaceFile(data []byte) error {
	fi, err := db.f.Stat()
	if err != nil {
		return err
	}
	tmp := filepath.Join(db.Dir, ".mailcover.bin.new")
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	defer f.Close()
	// The admin may run as root: the service must still be able to open the file.
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(db.Dir, DBFile)); err != nil {
		return err
	}
	d, err := os.Open(db.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ---------- Writing ----------

type change struct {
	off  int
	data []byte
}

// txn collects the changes of one operation. They apply to RAM immediately and go to disk all together.
type txn struct {
	db    *DB
	chg   []change
	dirty bool // RAM changed (even if only the meta)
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
	binary.BigEndian.PutUint64(t.db.meta[t.db.creditOff:], uint64(c))
	t.dirty = true
}

// randomFreeSlot picks a random free slot so that the order reveals nothing.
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

// tx runs fn under the lock and writes the changes to the journal and then in place.
// Before that, a pending journal of another process that crashed is replayed.
// If fn fails, the file is reloaded in case fn had already changed RAM.
// Once the journal is safely on disk, the operation counts as done: if the in-place
// write fails afterwards, the next load replays it from the journal.
func (db *DB) tx(fn func(t *txn) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.locked(func() error {
		if _, err := db.reopen(); err != nil {
			return err
		}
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
					db.stale = true // do not trust RAM, the next operation reloads first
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
		h := db.data[metaOff:db.head3Len]
		rand.Read(h[:nonceLen])
		aead.Seal(h[nonceLen:nonceLen], h[:nonceLen], db.meta, []byte(magic3))
		t.chg = append(t.chg, change{len(magic3), db.data[len(magic3) : len(magic3)+8]}, change{metaOff, h})
		journaled, err := db.commit(t.chg)
		if err != nil {
			if journaled {
				db.stale = true // it is in the journal and gets replayed on the next operation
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

// journalPending: is there a valid journal in the file that has not been wiped yet?
func (db *DB) journalPending() (bool, error) {
	var m [4]byte
	if _, err := db.f.ReadAt(m[:], int64(db.jrnOff)); err != nil {
		return false, err
	}
	return string(m[:]) == jrnMagic, nil
}

const jrnMagic = "JRN3"

// commit returns journaled = true as soon as the journal is safely on disk.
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
	if len(j) > db.jrnLen {
		return false, errors.New("journal too small")
	}
	if _, err := db.f.WriteAt(j, int64(db.jrnOff)); err != nil {
		return false, err
	}
	if err := db.f.Sync(); err != nil {
		// unclear whether it reached the disk: invalidate it, then nothing applies for sure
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
	if _, err := db.f.WriteAt(r, int64(db.jrnOff)); err != nil {
		return err
	}
	return db.f.Sync()
}

// replay applies a complete journal. An incomplete one is discarded; in that case nothing
// was written in place yet.
func (db *DB) replay() error {
	j := make([]byte, db.jrnLen)
	if _, err := db.f.ReadAt(j, int64(db.jrnOff)); err != nil {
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
			return db.wipeJournal(4) // incomplete: discard, otherwise every operation reloads
		}
		off := int(binary.BigEndian.Uint64(j[p:]))
		l := int(binary.BigEndian.Uint32(j[p+8:]))
		p += 12
		if l > len(j)-p || off < 0 || off+l > db.size || off < len(magic3) {
			return db.wipeJournal(4) // incomplete: discard, otherwise every operation reloads
		}
		chg = append(chg, change{off, j[p : p+l]})
		p += l
	}
	if p+32 > len(j) {
		return db.wipeJournal(4) // incomplete: discard, otherwise every operation reloads
	}
	if sum := sha256.Sum256(j[:p]); !bytes.Equal(sum[:], j[p:p+32]) {
		return db.wipeJournal(4) // incomplete: discard, otherwise every operation reloads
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

// ---------- Creation ----------

// CreateDB creates the file and dk. ownerKey wraps dk in owner slot 0.
func CreateDB(dir string, ownerKey []byte) error {
	if _, err := os.Stat(filepath.Join(dir, DBFile)); err == nil {
		return errors.New("mailcover.bin already exists")
	}
	aead, err := ownerAEAD3(ownerKey)
	if err != nil {
		return err
	}
	dk := make([]byte, 32)
	rand.Read(dk)
	l := layoutFor(MinAliases)
	data := make([]byte, l.size)
	rand.Read(data)
	copy(data, magic3)
	binary.BigEndian.PutUint64(data[len(magic3):], 1)
	nonce := data[ownOff3 : ownOff3+nonceLen]
	aead.Seal(data[ownOff3+nonceLen:ownOff3+nonceLen], nonce, dk, ownerAD3(0))
	meta := make([]byte, l.metaLen)
	meta[l.ownerMaskOff] = 1
	h := data[metaOff:l.head3Len]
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
	return os.Rename(tmp, filepath.Join(dir, DBFile))
}

func ownerAEAD3(ownerKey []byte) (interface {
	Seal(dst, nonce, pt, ad []byte) []byte
	Open(dst, nonce, ct, ad []byte) ([]byte, error)
}, error) {
	if len(ownerKey) != 32 {
		return nil, errors.New("owner key must be 32 bytes (base64)")
	}
	return chacha20poly1305.NewX(kdf(ownerKey, "owner", 32))
}

func ownerAD3(i int) []byte { return append([]byte(magic3), byte(i)) }

func (db *DB) ownerSlot(i int) []byte {
	o := ownOff3 + i*ownerLen
	return db.data[o : o+ownerLen]
}

// CheckOwner checks whether the owner key opens a used owner slot and returns its number.
func (db *DB) CheckOwner(ownerKey []byte) (int, error) {
	aead, err := ownerAEAD3(ownerKey)
	if err != nil {
		return 0, err
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	for i := 0; i < owners; i++ {
		if db.meta[db.ownerMaskOff]&(1<<i) == 0 {
			continue
		}
		o := db.ownerSlot(i)
		if dk, err := aead.Open(nil, o[:nonceLen], o[nonceLen:], ownerAD3(i)); err == nil && bytes.Equal(dk, db.dk) {
			return i, nil
		}
	}
	return 0, ErrOwnerKey
}

// AddOwner3 generates another random owner key.
func (db *DB) AddOwner3(ownerKey []byte) ([]byte, int, error) {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return nil, 0, err
	}
	var nk []byte
	slot := -1
	err := db.tx(func(t *txn) error {
		for i := 0; i < owners; i++ {
			if db.meta[db.ownerMaskOff]&(1<<i) != 0 {
				continue
			}
			nk = make([]byte, 32)
			rand.Read(nk)
			aead, _ := ownerAEAD3(nk)
			o := db.ownerSlot(i)
			rand.Read(o[:nonceLen])
			aead.Seal(o[nonceLen:nonceLen], o[:nonceLen], db.dk, ownerAD3(i))
			db.meta[db.ownerMaskOff] |= 1 << i
			t.chg = append(t.chg, change{ownOff3 + i*ownerLen, o})
			slot = i
			return nil
		}
		return ErrOwners
	})
	return nk, slot, err
}

// RemoveOwner3 overwrites an owner slot with random data. The last one stays.
func (db *DB) RemoveOwner3(ownerKey []byte, i int) error {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return err
	}
	return db.tx(func(t *txn) error {
		m := db.meta[db.ownerMaskOff]
		if i < 0 || i >= owners || m&(1<<i) == 0 {
			return fmt.Errorf("owner slot %d is not in use", i)
		}
		if m == 1<<i {
			return errors.New("this is the last owner, it stays")
		}
		o := db.ownerSlot(i)
		rand.Read(o)
		db.meta[db.ownerMaskOff] &^= 1 << i
		t.chg = append(t.chg, change{ownOff3 + i*ownerLen, o})
		return nil
	})
}

// ---------- Aliases ----------

// Lookup returns the target of an alias. v2 records first, then migrated v1 records.
func (db *DB) Lookup(alias string) (string, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	_, t, ok := db.findAlias(alias)
	return t, ok
}

func (db *DB) findAlias(alias string) (int, string, bool) {
	id, k := deriveAlias2(alias)
	if i, ok := db.find(db.alias, id); ok {
		if pt, ok := unseal(db.region(db.alias, i), id, k); ok && int(pt[0]) < ptLen {
			return i, string(pt[1 : 1+int(pt[0])]), true
		}
	}
	id, k = derive(alias) // v1
	if i, ok := db.find(db.alias, id); ok {
		if t, ok := openRecord(db.region(db.alias, i), id, k); ok {
			return i, t, true
		}
	}
	return 0, "", false
}

func (db *DB) aliasTaken(alias string) bool {
	id2, _ := deriveAlias2(alias)
	id1, _ := derive(alias)
	_, a := db.find(db.alias, id2)
	_, b := db.find(db.alias, id1)
	return a || b
}

func sealAlias(alias, target string) []byte {
	id, k := deriveAlias2(alias)
	pt := make([]byte, ptLen)
	pt[0] = byte(len(target))
	copy(pt[1:], target)
	return seal(recLen, id, k, pt)
}

// putPullAlias creates an alias with a pull target (not via validTarget, the target is not an address).
func (t *txn) putPullAlias(target string) (string, error) {
	alias := NewAliasLocal()
	for t.db.aliasTaken(alias) {
		alias = NewAliasLocal()
	}
	i, err := t.db.randomFreeSlot(t.db.alias)
	if err != nil {
		return "", err
	}
	t.put(t.db.alias, i, sealAlias(alias, target))
	return alias, nil
}

// putAlias creates an alias. If alias is empty, a random one is generated.
func (t *txn) putAlias(alias, target string) (string, error) {
	if err := validTarget(target); err != nil {
		return "", err
	}
	if alias == "" {
		for alias = NewAliasLocal(); t.db.aliasTaken(alias); alias = NewAliasLocal() {
		}
	} else if t.db.aliasTaken(alias) {
		return "", ErrExists
	}
	i, err := t.db.randomFreeSlot(t.db.alias)
	if err != nil {
		return "", err
	}
	t.put(t.db.alias, i, sealAlias(alias, target))
	return alias, nil
}

// AdminAlias creates an alias to any target (owner key, no account or credits).
func (db *DB) AdminAlias(ownerKey []byte, target, alias string) (string, error) {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return "", err
	}
	err := db.tx(func(t *txn) (err error) { alias, err = t.putAlias(alias, target); return })
	return alias, err
}

// AdminOff deletes an alias (owner key).
func (db *DB) AdminOff(ownerKey []byte, alias string) error {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return err
	}
	return db.DropAlias(alias, "")
}

// AdminRetarget changes the target of an alias (owner key).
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
		t.put(db.alias, i, sealAlias(alias, target))
		return nil
	})
}

// DropAlias deletes an alias. If want is set, only if the target is exactly want (stop address).
func (db *DB) DropAlias(alias, want string) error {
	return db.tx(func(t *txn) error {
		i, target, ok := db.findAlias(alias)
		if !ok || (want != "" && !sameAddr(target, want)) {
			return ErrUnknown
		}
		t.free(db.alias, i)
		return nil
	})
}

func sameAddr(a, b string) bool {
	x, ok1 := dkim.NormAddr(a)
	y, ok2 := dkim.NormAddr(b)
	return ok1 && ok2 && x == y
}

// ---------- Accounts ----------

// Account is the decrypted account record.
type Account struct {
	ID      [32]byte
	Credits uint32
	Addr    [MaxAddr][16]byte // Argon2id of the confirmed addresses, zero = empty
	Labels  [MaxDev][4]byte   // device labels, zero = empty
	// Pull: paid up to this day (since 1970), and the Ed25519 key that mail is encrypted to
	PullUntil uint32
	PullKey   [32]byte // Ed25519, mail is encrypted to it; zero = none (device revoked)
	PullLabel [4]byte  // device that owns the pull key
	// Bit i: Labels[i] = slot of its key record(2) ‖ id[:2] of that record, revoke deletes it along with the label.
	// Older labels are just random, their record goes only when the key logs in again.
	KeySlot uint8
	// Bit i: Labels[i] is an API token, not an SSH key (token.go). Older records: zero.
	TokenSlot uint8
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
	return append(p, a.KeySlot, a.TokenSlot)
}

func unmarshalAcct(id [32]byte, p []byte) (*Account, bool) {
	if len(p) < 1+4+MaxAddr*16+MaxDev*4 || p[0] != recAcct {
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
	// older records end here, the rest is zero padding
	if len(p) >= o+4+32+4 {
		a.PullUntil = binary.BigEndian.Uint32(p[o:])
		copy(a.PullKey[:], p[o+4:])
		copy(a.PullLabel[:], p[o+36:])
	}
	if len(p) >= o+4+32+4+1 {
		a.KeySlot = p[o+40]
	}
	if len(p) >= o+4+32+4+2 {
		a.TokenSlot = p[o+41]
	}
	return a, true
}

// Session is an authenticated SSH connection: key and, if present, its account.
type Session struct {
	Pub   []byte // public key in wire format
	Acct  [32]byte
	Label [4]byte
	Has   bool
}

// Whoami finds the account for a key. A key with a revoked label is deleted in the process.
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

// isTokenLabel reports whether the label belongs to an API token.
func (a *Account) isTokenLabel(l [4]byte) bool {
	for i, x := range a.Labels {
		if x == l && l != ([4]byte{}) {
			return a.IsToken(i + 1)
		}
	}
	return false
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
	i, ok := db.find(db.acct, id)
	if !ok {
		return acct, label, false
	}
	p, ok := unseal(db.region(db.acct, i), id, k)
	if !ok || p[0] != recKey {
		return acct, label, false
	}
	copy(acct[:], p[1:33])
	copy(label[:], p[33:37])
	return acct, label, true
}

func (db *DB) account(acct [32]byte) (*Account, bool) {
	id, k := deriveAcct(acct)
	i, ok := db.find(db.acct, id)
	if !ok {
		return nil, false
	}
	p, ok := unseal(db.region(db.acct, i), id, k)
	if !ok {
		return nil, false
	}
	return unmarshalAcct(acct, p)
}

// Account returns a copy of the account.
func (db *DB) Account(acct [32]byte) (*Account, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.account(acct)
}

func (t *txn) putAccount(a *Account) error {
	id, k := deriveAcct(a.ID)
	i, ok := t.db.find(t.db.acct, id)
	if !ok {
		var err error
		if i, err = t.db.randomFreeSlot(t.db.acct); err != nil {
			return err
		}
	}
	t.put(t.db.acct, i, seal(acctLen, id, k, a.marshal()))
	return nil
}

// dropStaleKey deletes the key record of a revoked device. If the key has an account: errHasAccount.
func (t *txn) dropStaleKey(pub []byte) error {
	id, _ := deriveKey(pub)
	i, ok := t.db.find(t.db.acct, id)
	if !ok {
		return nil
	}
	if acct, label, ok := t.db.keyRec(pub); ok {
		if a, ok := t.db.account(acct); ok && a.hasLabel(label) {
			return errHasAccount
		}
	}
	t.free(t.db.acct, i)
	return nil
}

// addDevice creates the key record and adds its label to the account (call putAccount afterwards).
// Label = slot of the record(2) ‖ id[:2]: this way revoke finds the record without knowing the key.
// Returns the index of the label.
func (t *txn) addDevice(a *Account, pub []byte) (int, error) {
	if err := t.dropStaleKey(pub); err != nil {
		return 0, err
	}
	n := slices.Index(a.Labels[:], [4]byte{})
	if n < 0 {
		return 0, errors.New("5 devices and tokens already, remove one first: revoke <n>")
	}
	id, k := deriveKey(pub)
	i, err := t.db.randomFreeSlot(t.db.acct)
	if err != nil {
		return 0, err
	}
	var l [4]byte
	binary.BigEndian.PutUint16(l[:], uint16(i))
	copy(l[2:], id)
	if l == ([4]byte{}) {
		return 0, ErrNoSpace // zero means empty; slot 0 and id[:2] = 0, so 1 in 2^32: try again
	}
	a.Labels[n] = l
	a.KeySlot |= 1 << n
	a.TokenSlot &^= 1 << n
	p := append([]byte{recKey}, a.ID[:]...)
	t.put(t.db.acct, i, seal(acctLen, id, k, append(p, l[:]...)))
	return n, nil
}

// createAccount creates the account and key record. The key must not have an account yet.
func (t *txn) createAccount(pub []byte, credits uint32) (*Account, error) {
	a := &Account{Credits: credits}
	rand.Read(a.ID[:])
	if _, err := t.addDevice(a, pub); err != nil {
		return nil, err
	}
	if err := t.putAccount(a); err != nil {
		return nil, err
	}
	t.addCredits(int64(credits))
	return a, nil
}

// hashIndex looks up the address among the confirmed ones. The hash is computed beforehand, outside the lock.
func (a *Account) hashIndex(h [16]byte) int {
	for i, x := range a.Addr {
		if x == h && h != [16]byte{} {
			return i
		}
	}
	return -1
}

// NewForAccount creates an alias for an account: the target must be confirmed, costs one credit.
func (db *DB) NewForAccount(acct [32]byte, target string) (string, error) {
	h := addrHash(acct, target)
	var alias string
	err := db.tx(func(t *txn) error {
		var err error
		alias, err = t.newAlias(acct, h, target)
		return err
	})
	return alias, err
}

// newAlias: h is Argon2id of target, computed before the transaction.
func (t *txn) newAlias(acct [32]byte, h [16]byte, target string) (string, error) {
	a, ok := t.db.account(acct)
	if !ok {
		return "", ErrNoAccount
	}
	if a.hashIndex(h) < 0 {
		return "", ErrNotVerified
	}
	if a.Credits == 0 {
		return "", ErrNoCredit
	}
	alias, err := t.putAlias("", target)
	if err != nil {
		return "", err
	}
	a.Credits--
	t.addCredits(-1)
	return alias, t.putAccount(a)
}

// NewPullForAccount creates a pull alias: pull must be paid, costs one credit.
func (db *DB) NewPullForAccount(acct [32]byte, now time.Time) (string, error) {
	var alias string
	err := db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return ErrNoAccount
		}
		if int64(a.PullUntil) < now.Unix()/86400 {
			return ErrNoPull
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

// OffForAccount deletes an alias if its target is a confirmed address of the account.
func (db *DB) OffForAccount(acct [32]byte, alias string) error {
	db.mu.RLock()
	_, target, ok := db.findAlias(alias)
	db.mu.RUnlock()
	if !ok {
		return ErrUnknown
	}
	var h [16]byte
	if !IsPull(target) {
		h = addrHash(acct, target)
	}
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok || (IsPull(target) && target != pullTarget(a.ID)) || (!IsPull(target) && a.hashIndex(h) < 0) {
			return ErrUnknown
		}
		i, now, ok := db.findAlias(alias)
		if !ok || now != target {
			return ErrUnknown
		}
		t.free(db.alias, i)
		return nil
	})
}

// AddAddress adds a confirmed address (after verify).
func (db *DB) AddAddress(acct [32]byte, addr string) error {
	h := addrHash(acct, addr)
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return ErrNoAccount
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

// Forget removes a confirmed address.
func (db *DB) Forget(acct [32]byte, addr string) error {
	h := addrHash(acct, addr)
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return ErrNoAccount
		}
		i := a.hashIndex(h)
		if i < 0 {
			return ErrNotVerified
		}
		a.Addr[i] = [16]byte{}
		return t.putAccount(a)
	})
}

// LinkKey attaches a new key to an account (link <code>).
// issuer is the device that issued the code; if it has been revoked since, the code is not valid.
func (db *DB) LinkKey(acct [32]byte, issuer [4]byte, pub []byte) error {
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok || !a.hasLabel(issuer) || a.isTokenLabel(issuer) {
			return ErrNoAccount
		}
		if _, err := t.addDevice(a, pub); err != nil {
			return err
		}
		return t.putAccount(a)
	})
}

// Revoke revokes the n-th device (starting at 1). The last SSH key stays; API tokens can always go.
func (db *DB) Revoke(acct [32]byte, n int) error {
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return ErrNoAccount
		}
		left := 0
		for i, l := range a.Labels {
			if l != ([4]byte{}) && !a.IsToken(i+1) {
				left++
			}
		}
		if n < 1 || n > MaxDev || a.Labels[n-1] == ([4]byte{}) {
			return errors.New("no device with this number, see: keys")
		}
		if left == 1 && !a.IsToken(n) {
			return errors.New("this is the last device, it stays")
		}
		if a.PullLabel == a.Labels[n-1] {
			// the revoked device holds the pull key: stop encrypting to it
			a.PullKey, a.PullLabel = [32]byte{}, [4]byte{}
		}
		if l := a.Labels[n-1]; a.KeySlot&(1<<(n-1)) != 0 {
			// delete the key record right away, otherwise it would stay until the key logs in again
			if i := int(binary.BigEndian.Uint16(l[:])); db.used(db.acct, i) && bytes.Equal(db.region(db.acct, i)[:2], l[2:]) {
				t.free(db.acct, i)
			}
			a.KeySlot &^= 1 << (n - 1)
		}
		a.Labels[n-1] = [4]byte{}
		a.TokenSlot &^= 1 << (n - 1)
		return t.putAccount(a)
	})
}

// DeleteAccount removes the account, every device and token on it, and its unused credits. The aliases stay:
// nobody but their owner knows which ones belong to it.
func (db *DB) DeleteAccount(acct [32]byte) error {
	return db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return ErrNoAccount
		}
		for n, l := range a.Labels {
			if l == ([4]byte{}) || a.KeySlot&(1<<n) == 0 {
				continue // records of older devices go when their key logs in the next time
			}
			if i := int(binary.BigEndian.Uint16(l[:])); db.used(areaAcct, i) && bytes.Equal(db.region(areaAcct, i)[:2], l[2:]) {
				t.free(areaAcct, i)
			}
		}
		id, _ := deriveAcct(acct)
		if i, ok := db.find(areaAcct, id); ok {
			t.free(areaAcct, i)
		}
		t.addCredits(-int64(a.Credits))
		return nil
	})
}

// AdminAccount directly creates an account with a confirmed address and credits (owner key).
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

// ---------- Vouchers ----------

// month counts months since January 2026, for freeing old voucher slots.
func month(t time.Time) uint16 {
	return uint16((t.Year()-2026)*12 + int(t.Month()) - 1)
}

func (db *DB) voucherMonth(i int) uint16 {
	return binary.BigEndian.Uint16(db.meta[db.monthOff+2*i:])
}

// freeOldVouchers frees slots whose month is at least 5 months ago, without opening them.
// The redemption period is 90 days, after that the voucher can never be valid again.
// At most maxFree per operation so the journal is big enough; the rest is handled on the next redemption.
// Month + 5: the redemption period (90 days, measured in blocks and longer with slow blocks) is
// surely over, even when redeemed at the end of a month.
func (t *txn) freeOldVouchers(now time.Time) {
	const maxFree = 16
	m := month(now)
	n := 0
	for i := 0; i < NumVouchers && n < maxFree; i++ {
		if t.db.used(t.db.vouch, i) && m >= t.db.voucherMonth(i)+5 {
			t.free(t.db.vouch, i)
			n++
		}
	}
}

// Redeem credits a voucher: records it as used and adds the credits to the account.
// If the key has no account yet, one is created.
func (db *DB) Redeem(pub []byte, voucher string, credits uint32, paid uint64, now time.Time) (*Account, error) {
	return db.redeem(pub, voucher, credits, paid, now, nil)
}

// RedeemPull credits a pull voucher: credits and days days of pull. The session's key
// becomes the pull key if the account has none yet; it must be Ed25519.
func (db *DB) RedeemPull(pub []byte, voucher string, credits, days uint32, paid uint64, now time.Time) (*Account, error) {
	edPub, err := PullKeyOf(pub)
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

// SetPullKey makes this device's key the pull key (pullkey). New pull mails are
// then encrypted to it, the aliases stay.
func (db *DB) SetPullKey(acct [32]byte, label [4]byte, pub []byte) (*Account, error) {
	edPub, err := PullKeyOf(pub)
	if err != nil {
		return nil, err
	}
	var out *Account
	err = db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
			return ErrNoAccount
		}
		if a.PullUntil == 0 {
			return ErrNoPull
		}
		if !slices.Contains(a.Labels[:], label) || label == ([4]byte{}) {
			return ErrNoAccount // revoked in the meantime
		}
		a.PullKey, a.PullLabel = edPub, label
		out = a
		return t.putAccount(a)
	})
	return out, err
}

// voucherKeys: a redeemed voucher is recorded as used under these names. Paid
// vouchers also under their payment ID: whoever searches offline for two vouchers with the same 8-byte ID
// (birthday search) still gets only one for a single payment.
func voucherKeys(v string) []string {
	if strings.HasPrefix(v, "a-") || strings.HasPrefix(v, "apple:") {
		return []string{v}
	}
	pid := PaymentID(v)
	return []string{v, "pid:" + hex.EncodeToString(pid[:])}
}

// FreeCredits is what an iPhone gets once, without paying. Enough to try forwarding, not pull.
const FreeCredits = 3

// HasAccount reports whether this key belongs to an account.
func (db *DB) HasAccount(pub []byte) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	_, _, ok := db.keyRec(pub)
	return ok
}

// GrantFree creates an account with the free credits for a key that has none.
func (db *DB) GrantFree(pub []byte) (*Account, error) {
	var out *Account
	err := db.tx(func(t *txn) error {
		if _, _, ok := db.keyRec(pub); ok {
			return errHasAccount
		}
		var err error
		out, err = t.createAccount(pub, FreeCredits)
		return err
	})
	return out, err
}

func (db *DB) redeem(pub []byte, voucher string, credits uint32, paid uint64, now time.Time, extra func(*Account, [4]byte)) (*Account, error) {
	var out *Account
	err := db.tx(func(t *txn) error {
		keys := voucherKeys(voucher)
		for _, k := range keys {
			if id, _ := deriveVoucher(k); db.has(db.vouch, id) {
				return ErrUsed
			}
		}
		t.freeOldVouchers(now)
		for _, k := range keys {
			vid, vk := deriveVoucher(k)
			vi, err := db.randomFreeSlot(db.vouch)
			if err != nil {
				return err
			}
			t.put(db.vouch, vi, seal(vouchLen, vid, vk, binary.BigEndian.AppendUint64(nil, paid)))
			binary.BigEndian.PutUint16(db.meta[db.monthOff+2*vi:], month(now))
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

// VoucherUsed reports whether a voucher has already been redeemed.
func (db *DB) VoucherUsed(voucher string) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	for _, k := range voucherKeys(voucher) {
		if id, _ := deriveVoucher(k); db.has(db.vouch, id) {
			return true
		}
	}
	return false
}

func (db *DB) has(a area, id []byte) bool {
	_, ok := db.find(a, id)
	return ok
}

// CanSell reports whether sales are still open: outstanding credits plus used aliases below 80 % of the slots.
func (db *DB) CanSell(credits int) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.credits()+uint64(db.count(db.alias))+uint64(credits) < uint64(db.alias.n)*8/10
}

// Stats for the admin: used slots and outstanding credits.
func (db *DB) Stats() (aliases, accts, vouchers int, credits uint64) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.count(db.alias), db.count(db.acct), db.count(db.vouch), db.credits()
}

var (
	errHasAccount  = errors.New("this key already has an account")
	ErrNoAccount   = errors.New("no account yet, redeem a voucher first")
	ErrNotVerified = errors.New("this address is not confirmed yet, run: verify")
)

// ---------- Migration from v1 ----------

// MigrateV1 moves all records from aliases.bin (v1) to random slots. The records stay as they are;
// they still open with the v1 derivation. Afterwards aliases.bin is overwritten with random data and deleted.
func (db *DB) MigrateV1(ownerKey []byte) (int, error) {
	if _, err := db.CheckOwner(ownerKey); err != nil {
		return 0, err
	}
	old, err := loadTable(db.Dir)
	if err != nil {
		return 0, err
	}
	bm, err := old.openBitmap(ownerKey)
	if err != nil {
		return 0, err
	}
	// In small operations so the journal is big enough. Records already migrated are skipped,
	// so an aborted run can simply be repeated; aliases.bin stays until the end.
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
				if _, ok := db.find(db.alias, rec[:idLen]); ok {
					continue
				}
				j, err := db.randomFreeSlot(db.alias)
				if err != nil {
					return err
				}
				t.put(db.alias, j, rec)
				n++
			}
			return nil
		})
		if err != nil {
			return n, err
		}
	}
	p := filepath.Join(db.Dir, dataFile)
	r := make([]byte, fileLen)
	rand.Read(r)
	os.WriteFile(p, r, 0o600)
	return n, os.Remove(p)
}
