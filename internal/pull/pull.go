// Package pull stores mail for pull aliases, encrypted on arrival, until the account fetches it.
package pull

// Pull: mails to pull aliases are not forwarded but encrypted in memory on receipt to the account's
// pull key (age, ssh-ed25519) and only then written. The disk holds only ciphertext, for at most
// PullTTL; fetching and deleting with ack happen over SSH.
//
// Mailbox: every account has a fixed mailbox ID box = KDF(account ID). It is in the target of the
// pull aliases ("pull:<box>"). The directory is named HMAC(dk, box) and holds "until" (paid until, days
// since 1970), "key" (pull key, hex) and the mails as <id>.age. Another account with the same
// SSH key has a different box, so it never reaches this mailbox. The account can change the key
// (pullkey), the aliases stay.
//
// Against spam flooding: every paid mailbox has a guaranteed floor (pullFloor). Above it, it grows
// up to Quota only from the shared remainder, and only as long as every other paid mailbox keeps
// its floor free. Pull is sold only while all floors together take at most half the capacity
// (CanSell). What counts is used disk space (blocks), not file size.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/DGTL-Solutions/mailcover/internal/agecrypt"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

const (
	PullTTL     = 72 * time.Hour
	pullQuota   = 200 << 20 // per mailbox
	pullGrace   = 30        // days after expiry, then the directory is deleted
	Credits     = 20        // aliases included in the pull year
	Days        = 365
	pullReserve = 2 << 30   // always kept free on the pull disk, belongs to no mailbox
	pullFloor   = 30 << 20  // one full-size mail (25 MB) always fits
	PerIP       = 100 << 20 // per sender IP (IPv6 per /64) and hour into pull mailboxes
	MaxPulls    = 2         // concurrent pull fetches in total, one per mailbox
)

// Deadline for pull: stop after IdleTimeout without progress, otherwise after MaxDuration. Atomic because tests
// shorten them and server goroutines can outlive a test.
var IdleTimeout, MaxDuration atomic.Int64 // nanoseconds

func init() {
	IdleTimeout.Store(int64(time.Minute))
	MaxDuration.Store(int64(10 * time.Minute))
}

var (
	ErrBoxFull    = errors.New("mailbox full, pull first")
	ErrBoxExpired = errors.New("mailbox expired")
	ErrBoxNoKey   = errors.New("mailbox has no key")
	ErrDiskFull   = errors.New("pull disk full")
	ErrBusy       = errors.New("a pull is already running, try again in a minute")
)

func sshWire(k [32]byte) []byte {
	pk, _ := ssh.NewPublicKey(ed25519.PublicKey(k[:]))
	return pk.Marshal()
}

// alloc estimates the disk space a file uses: rounded up to 4 KiB plus one block of overhead.
func alloc(n int64) int64 { return (n+4095)&^4095 + 4096 }

// Boxes manages the mailboxes under Dir.
type Boxes struct {
	Dir   string
	DB    *store.DB
	Quota int64 // per mailbox, 0 = pullQuota
	Floor int64 // guaranteed per mailbox, 0 = pullFloor
	Cap   int64 // usable for pull, 0 = disk size minus pullReserve
	// OnStore is called with the mailbox's directory name after a mail was saved (push notifications). It must not
	// block.
	OnStore func(dir string)

	mu    sync.Mutex
	idx   map[string]*boxState // directory name -> state, read from disk on first access
	total int64
	pulls int
}

type boxState struct {
	used     int64 // used, including reserved writes
	inflight int64 // of which reserved but not yet on disk
	until    uint32
	key      [32]byte
	pulling  bool
}

func (b *Boxes) limits() (quota, floor int64) {
	quota, floor = b.Quota, b.Floor
	if quota == 0 {
		quota = pullQuota
	}
	if floor == 0 {
		floor = pullFloor
	}
	return
}

// load reads the state of all mailboxes. Only under b.mu.
func (b *Boxes) load() {
	if b.idx != nil {
		return
	}
	b.idx, b.total = map[string]*boxState{}, 0
	if b.Cap == 0 {
		if size, err := diskSize(b.Dir); err == nil && size > pullReserve {
			b.Cap = int64(size - pullReserve)
		}
	}
	boxes, _ := os.ReadDir(b.Dir)
	for _, bx := range boxes {
		if !bx.IsDir() {
			continue
		}
		d := filepath.Join(b.Dir, bx.Name())
		st := &boxState{until: readUntil(d), key: readKey(d)}
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if i, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), ".age") {
				st.used += alloc(i.Size())
			}
		}
		b.idx[bx.Name()] = st
		b.total += st.used
	}
}

func (b *Boxes) state(name string) *boxState {
	b.load()
	st := b.idx[name]
	if st == nil {
		st = &boxState{}
		b.idx[name] = st
	}
	return st
}

// reservedFor: floors of the other paid mailboxes that are not yet used.
func (b *Boxes) reservedFor(self string, today uint32, floor int64) int64 {
	var r int64
	for name, st := range b.idx {
		if name != self && st.until >= today && st.used < floor {
			r += floor - st.used
		}
	}
	return r
}

// Sync brings the mailbox's expiry and key in line with the account and creates it.
// Called after every redemption and on every pull command, so an error heals itself the
// next time. An empty key removes it (device revoked): then mail waits (4xx).
func (b *Boxes) Sync(box string, key [32]byte, until uint32) error {
	name := b.DB.BoxDir(box)
	d := filepath.Join(b.Dir, name)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state(name)
	if st.until == until && st.key == key {
		if _, err := os.Stat(d); err == nil {
			return nil
		}
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	if st.key != key {
		// The push registration belongs to the old key's device, which can no longer read new mail
		if err := os.Remove(filepath.Join(d, pushFile)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := writeFileAtomic(filepath.Join(d, "until"), []byte(strconv.FormatUint(uint64(until), 10))); err != nil {
		return err
	}
	if key == ([32]byte{}) {
		if err := os.Remove(filepath.Join(d, "key")); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else if err := writeFileAtomic(filepath.Join(d, "key"), []byte(hex.EncodeToString(key[:]))); err != nil {
		return err
	}
	st.until, st.key = until, key
	return nil
}

// State: paid and with a key? For route, so that expired looks like unknown.
func (b *Boxes) State(box string, now time.Time) error {
	name := b.DB.BoxDir(box)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state(name)
	switch {
	case st.until < uint32(now.Unix()/86400):
		return ErrBoxExpired
	case st.key == ([32]byte{}):
		return ErrBoxNoKey
	}
	return nil
}

// CanSell reports whether one more mailbox with a full floor fits: all floors together
// at most half the capacity, the rest stays a shared buffer.
func (b *Boxes) CanSell(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.load()
	_, floor := b.limits()
	today := uint32(now.Unix() / 86400)
	n := int64(1)
	for _, st := range b.idx {
		if st.until >= today {
			n++
		}
	}
	return b.Cap > 0 && n*floor <= b.Cap/2
}

func readUntil(d string) uint32 {
	s, err := os.ReadFile(filepath.Join(d, "until"))
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(s)), 10, 32)
	return uint32(n)
}

func readKey(d string) [32]byte {
	var k [32]byte
	s, err := os.ReadFile(filepath.Join(d, "key"))
	if err != nil {
		return k
	}
	if b, err := hex.DecodeString(strings.TrimSpace(string(s))); err == nil && len(b) == 32 {
		copy(k[:], b)
	}
	return k
}

// Store encrypts msg to the mailbox's key and saves it. msg is wiped afterwards.
func (b *Boxes) Store(box string, msg []byte, now time.Time) error {
	defer clear(msg)
	name := b.DB.BoxDir(box)
	d := filepath.Join(b.Dir, name)
	today := uint32(now.Unix() / 86400)
	b.mu.Lock()
	st := b.state(name)
	until, key := st.until, st.key
	b.mu.Unlock()
	if until < today {
		return ErrBoxExpired
	}
	if key == ([32]byte{}) {
		return ErrBoxNoKey
	}
	ct, err := agecrypt.Encrypt(sshWire(key), msg)
	if err != nil {
		return err
	}
	n := alloc(int64(len(ct)))

	// Reserve space under the lock, write without it
	b.mu.Lock()
	quota, floor := b.limits()
	switch {
	case st.used+n > quota:
		b.mu.Unlock()
		return ErrBoxFull
	case st.used+n <= floor:
		// guaranteed
	case b.total+n+b.reservedFor(name, today, floor) > b.Cap:
		b.mu.Unlock()
		return ErrDiskFull
	}
	// Last safeguard in case the disk is full in a way we did not expect
	if free, err := diskFree(b.Dir); err != nil || free < uint64(n)+pullReserve/4 {
		b.mu.Unlock()
		return ErrDiskFull
	}
	st.used += n
	st.inflight += n
	b.total += n
	b.mu.Unlock()

	id := make([]byte, 16)
	rand.Read(id)
	path := filepath.Join(d, hex.EncodeToString(id)+".age")
	err = writeFileAtomic(path, ct)
	b.mu.Lock()
	st.inflight -= n
	if err != nil {
		os.Remove(path) // not safely on disk: 4xx, the sender tries again
		st.used -= n
		b.total -= n
	}
	b.mu.Unlock()
	if err == nil && b.OnStore != nil {
		b.OnStore(name)
	}
	return err
}

// pushFile holds a mailbox's push registration, sealed by the database (store.SealPush).
const pushFile = "push"

// Push is the device that is told when mail arrives: an APNs device token. Nothing about the mail goes along.
type Push struct {
	Token   []byte
	Sandbox bool // development build of the app: Apple's sandbox servers
}

// MaxPushToken bounds the device token. Apple's are 32 bytes today and documented as variable length.
const MaxPushToken = 100

// SetPush registers a device for the mailbox, tied to the pull key it can read with: a new pull key silences it.
func (b *Boxes) SetPush(box string, key [32]byte, p Push) error {
	if len(p.Token) == 0 || len(p.Token) > MaxPushToken || key == ([32]byte{}) {
		return errors.New("invalid push registration")
	}
	name := b.DB.BoxDir(box)
	d := filepath.Join(b.Dir, name)
	plain := make([]byte, 0, 2+32+len(p.Token))
	flags := byte(0)
	if p.Sandbox {
		flags = 1
	}
	plain = append(append(append(plain, 1, flags), key[:]...), p.Token...)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state(name).key != key {
		return ErrBoxNoKey // the key changed in the meantime
	}
	return writeFileAtomic(filepath.Join(d, pushFile), b.DB.SealPush(name, plain))
}

// ClearPush removes the mailbox's push registration.
func (b *Boxes) ClearPush(box string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := os.Remove(filepath.Join(b.Dir, b.DB.BoxDir(box), pushFile))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// PushFor returns the registration of a mailbox directory, if there is one for its current key and the mailbox is
// paid.
func (b *Boxes) PushFor(dir string, now time.Time) (Push, bool) {
	if !validDir(dir) {
		return Push{}, false
	}
	b.mu.Lock()
	st := b.state(dir)
	key, until := st.key, st.until
	b.mu.Unlock()
	if key == ([32]byte{}) || until < uint32(now.Unix()/86400) {
		return Push{}, false
	}
	sealed, err := os.ReadFile(filepath.Join(b.Dir, dir, pushFile))
	if err != nil {
		return Push{}, false
	}
	plain, ok := b.DB.OpenPush(dir, sealed)
	if !ok || len(plain) < 2+32+1 || plain[0] != 1 || [32]byte(plain[2:34]) != key {
		return Push{}, false
	}
	return Push{Token: plain[34:], Sandbox: plain[1]&1 == 1}, true
}

// DropPush removes a registration Apple called unknown, unless it was replaced in the meantime.
func (b *Boxes) DropPush(dir string, token []byte) {
	if !validDir(dir) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	path := filepath.Join(b.Dir, dir, pushFile)
	sealed, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if plain, ok := b.DB.OpenPush(dir, sealed); ok && len(plain) > 34 && string(plain[34:]) == string(token) {
		os.Remove(path)
	}
}

// validDir: a directory name as BoxDir makes it, so no path can leave Dir.
func validDir(dir string) bool {
	_, err := hex.DecodeString(dir)
	return len(dir) == 32 && err == nil
}

// ProgressWriter writes in pieces and reports each finished piece, so the pull deadline depends on
// progress and not on the size of a mail.
type ProgressWriter struct {
	W  io.Writer
	OK func()
}

func (p ProgressWriter) Write(b []byte) (int, error) {
	n := 0
	for len(b) > 0 {
		k, err := p.W.Write(b[:min(len(b), 32<<10)])
		n += k
		if err != nil {
			return n, err
		}
		p.OK()
		b = b[k:]
	}
	return n, nil
}

type Entry struct {
	ID   string
	Size int64
	Time time.Time
}

// Pull calls fn for each waiting mail, oldest first, one after the other from disk.
// At most one fetch runs per mailbox, at most MaxPulls in total. Anything older than PullTTL is
// no longer delivered, even if the cleanup has not run yet.
func (b *Boxes) Pull(box string, now time.Time, fn func(e Entry, data []byte) error) error {
	name := b.DB.BoxDir(box)
	d := filepath.Join(b.Dir, name)
	b.mu.Lock()
	st := b.state(name)
	if st.pulling || b.pulls >= MaxPulls {
		b.mu.Unlock()
		return ErrBusy
	}
	st.pulling = true
	b.pulls++
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		st.pulling = false
		b.pulls--
		b.mu.Unlock()
	}()

	ents, err := os.ReadDir(d)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []Entry
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".age") {
			continue
		}
		if i, err := e.Info(); err == nil && now.Sub(i.ModTime()) <= PullTTL {
			list = append(list, Entry{strings.TrimSuffix(e.Name(), ".age"), i.Size(), i.ModTime()})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Time.Before(list[j].Time) })
	for _, e := range list {
		data, err := os.ReadFile(filepath.Join(d, e.ID+".age"))
		if err != nil {
			continue // deleted in the meantime
		}
		if err := fn(e, data); err != nil {
			return err
		}
	}
	return nil
}

// Ack deletes fetched mails. Unknown IDs are silently skipped.
func (b *Boxes) Ack(box string, ids []string) int {
	name := b.DB.BoxDir(box)
	d := filepath.Join(b.Dir, name)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state(name)
	n := 0
	for _, id := range ids {
		if len(id) != 32 {
			continue
		}
		if _, err := hex.DecodeString(id); err != nil {
			continue
		}
		if b.remove(st, filepath.Join(d, id+".age")) {
			n++
		}
	}
	return n
}

// remove deletes a file and subtracts its space. Only under b.mu.
func (b *Boxes) remove(st *boxState, path string) bool {
	i, err := os.Stat(path)
	if err != nil || os.Remove(path) != nil {
		return false
	}
	if strings.HasSuffix(path, ".age") {
		st.used -= alloc(i.Size())
		b.total -= alloc(i.Size())
	}
	return true
}

// Usage: size and number of waiting mails.
func (b *Boxes) Usage(box string) (int64, int) {
	ents, _ := os.ReadDir(filepath.Join(b.Dir, b.DB.BoxDir(box)))
	var sum int64
	n := 0
	for _, e := range ents {
		if i, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), ".age") {
			sum += i.Size()
			n++
		}
	}
	return sum, n
}

// Sweep deletes mails older than PullTTL and mailboxes that expired more than pullGrace days ago.
// Afterwards the state is re-read from disk so no counting errors persist. Reserved,
// not yet written mails are counted too.
func (b *Boxes) Sweep(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.load()
	for name, st := range b.idx {
		d := filepath.Join(b.Dir, name)
		if int64(st.until)+pullGrace < now.Unix()/86400 {
			os.RemoveAll(d)
			continue
		}
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if e.Name() == "until" || e.Name() == "key" || e.Name() == pushFile {
				continue
			}
			if i, err := e.Info(); err == nil && now.Sub(i.ModTime()) > PullTTL {
				b.remove(st, filepath.Join(d, e.Name()))
			}
		}
	}
	// Recount without replacing the states: running fetches and writes hold pointers to them.
	boxes, _ := os.ReadDir(b.Dir)
	for _, bx := range boxes {
		if bx.IsDir() {
			b.state(bx.Name())
		}
	}
	b.total = 0
	for name, st := range b.idx {
		d := filepath.Join(b.Dir, name)
		if _, err := os.Stat(d); os.IsNotExist(err) && !st.pulling && st.inflight == 0 {
			delete(b.idx, name)
			continue
		}
		st.until, st.key, st.used = readUntil(d), readKey(d), st.inflight
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if i, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), ".age") {
				st.used += alloc(i.Size())
			}
		}
		b.total += st.used
	}
}

// diskFree returns the free bytes of the disk under dir. A variable so tests can replace it.
var diskFree = func(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// diskSize returns the size of the disk under dir.
var diskSize = func(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Blocks * uint64(st.Bsize), nil
}

// writeFileAtomic writes via a temporary file with its own name and fsync, so a half-written file is
// never visible and concurrent writers do not get in each other's way.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Running returns the number of pulls in progress (used by tests).
func (b *Boxes) Running() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pulls
}
