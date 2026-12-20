package main

// Pull: Mails an Pull-Aliasse gehen nicht weiter, sondern werden beim Empfang im Speicher an den
// Ed25519-Schlüssel des Kontos verschlüsselt (age) und erst dann geschrieben. Auf der Platte liegt
// nur Chiffretext, höchstens PullTTL lang; abgeholt und mit ack gelöscht wird über SSH.
//
// Ein Postfach ist ein Ordner, sein Name ein HMAC aus dk und Schlüssel: ohne dk nicht zuzuordnen.
// Darin "until" (bezahlt bis, Tage seit 1970) und die Mails als <id>.age.

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	pullPrefix  = "pull:"
	PullTTL     = 72 * time.Hour
	pullQuota   = 200 << 20 // je Postfach
	pullGrace   = 30        // Tage nach Ablauf, dann wird der Ordner gelöscht
	pullBatch   = 64 << 20  // höchstens so viel je pull
	pullCredits = 20        // im Pull-Jahr enthaltene Aliasse
	pullDays    = 365
	pullReserve = 2 << 30   // so viel bleibt auf der Pull-Platte immer frei, gehört zu keinem Postfach
	pullFloor   = 30 << 20  // eine Mail in voller Größe (25 MB) passt immer; so viel bekommt jedes bezahlte Postfach immer, egal was andere tun
	pullPerIP   = 100 << 20 // je Absender-IP (IPv6 je /64) und Stunde in Pull-Postfächer
)

var (
	errNeedEd25519 = errors.New("pull needs an ed25519 key: ssh-keygen -t ed25519 -f ~/.ssh/mailcover")
	errBoxFull     = errors.New("mailbox full, pull first")
	errBoxExpired  = errors.New("mailbox expired")
	errDiskFull    = errors.New("pull disk full")
)

func isPull(target string) bool { return strings.HasPrefix(target, pullPrefix) }

func pullTarget(k [32]byte) string { return pullPrefix + hex.EncodeToString(k[:]) }

func pullKeyFromTarget(target string) ([32]byte, bool) {
	var k [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(target, pullPrefix))
	if !isPull(target) || err != nil || len(b) != 32 {
		return k, false
	}
	copy(k[:], b)
	return k, true
}

// pullKeyOf holt den rohen Ed25519-Schlüssel aus einem SSH-Schlüssel im Wire-Format.
func pullKeyOf(pub []byte) ([32]byte, error) {
	var k [32]byte
	pk, err := ssh.ParsePublicKey(pub)
	if err != nil {
		return k, errNeedEd25519
	}
	ck, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return k, errNeedEd25519
	}
	ed, ok := ck.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return k, errNeedEd25519
	}
	copy(k[:], ed)
	return k, nil
}

func sshWire(k [32]byte) []byte {
	pk, _ := ssh.NewPublicKey(ed25519.PublicKey(k[:]))
	return pk.Marshal()
}

// BoxID ist der Ordnername eines Postfachs.
func (db *DB) BoxID(k [32]byte) string {
	db.mu.RLock()
	m := hmac.New(sha256.New, db.dk)
	db.mu.RUnlock()
	m.Write([]byte("mailcover/v2/box"))
	m.Write(k[:])
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// Boxes verwaltet die Postfächer unter Dir.
//
// Gegen Vollspammen: Jedes bezahlte Postfach hat einen garantierten Boden (pullFloor). Darüber
// wächst es bis Quota nur aus dem gemeinsamen Rest, und nur solange allen anderen bezahlten
// Postfächern ihr Boden frei bleibt. Wer viele Postfächer flutet, füllt also höchstens den Rest;
// kein Postfach fällt dadurch unter seinen Boden. Verkauft wird Pull nur, solange die Böden
// aller Postfächer zusammen höchstens die halbe Kapazität belegen (CanSell).
type Boxes struct {
	Dir   string
	DB    *DB
	Quota int64 // je Postfach, 0 = pullQuota
	Floor int64 // garantiert je Postfach, 0 = pullFloor
	Cap   int64 // für Pull nutzbar, 0 = Plattengröße minus pullReserve
	mu    sync.Mutex
	idx   map[string]*boxState // Ordnername -> Stand, beim ersten Zugriff von der Platte gelesen
	total int64
}

type boxState struct {
	used  int64
	until uint32
}

func (b *Boxes) dir(k [32]byte) string { return filepath.Join(b.Dir, b.DB.BoxID(k)) }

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

// load liest den Stand aller Postfächer. Nur unter b.mu.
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
		st := &boxState{until: readUntil(d)}
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if i, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), ".age") {
				st.used += i.Size()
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

// reservedFor: Böden der anderen bezahlten Postfächer, die noch nicht belegt sind.
func (b *Boxes) reservedFor(self string, today uint32, floor int64) int64 {
	var r int64
	for name, st := range b.idx {
		if name != self && st.until >= today && st.used < floor {
			r += floor - st.used
		}
	}
	return r
}

// Renew setzt das bezahlte Ende eines Postfachs und legt es an.
func (b *Boxes) Renew(k [32]byte, until uint32) error {
	d := b.dir(k)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(d, "until"), []byte(strconv.FormatUint(uint64(until), 10))); err != nil {
		return err
	}
	b.mu.Lock()
	b.state(filepath.Base(d)).until = until
	b.mu.Unlock()
	return nil
}

// CanSell sagt, ob noch ein Postfach mit vollem Boden Platz hat: alle Böden zusammen
// höchstens die halbe Kapazität, der Rest bleibt gemeinsamer Puffer.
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

// Store verschlüsselt msg an k und legt es ab. msg wird danach gelöscht.
func (b *Boxes) Store(k [32]byte, msg []byte, now time.Time) error {
	d := b.dir(k)
	name := filepath.Base(d)
	today := uint32(now.Unix() / 86400)
	b.mu.Lock()
	paid := b.state(name).until >= today
	b.mu.Unlock()
	if !paid {
		clear(msg)
		return errBoxExpired
	}
	ct, err := ageEncrypt(sshWire(k), msg)
	clear(msg)
	if err != nil {
		return err
	}
	n := int64(len(ct))
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state(name)
	quota, floor := b.limits()
	switch {
	case st.used+n > quota:
		return errBoxFull
	case st.used+n <= floor:
		// garantiert
	case b.total+n+b.reservedFor(name, today, floor) > b.Cap:
		return errDiskFull
	}
	// Letzte Sicherung, falls die Platte anders voll ist als gedacht
	if free, err := diskFree(b.Dir); err != nil || free < uint64(n)+pullReserve/4 {
		return errDiskFull
	}
	id := make([]byte, 16)
	rand.Read(id)
	if err := writeFileAtomic(filepath.Join(d, hex.EncodeToString(id)+".age"), ct); err != nil {
		return err
	}
	st.used += n
	b.total += n
	return nil
}

type pulled struct {
	ID   string
	Data []byte
	Time time.Time
}

// List liefert die ältesten Mails bis zusammen pullBatch, und ob noch mehr da sind.
func (b *Boxes) List(k [32]byte) ([]pulled, bool, error) {
	d := b.dir(k)
	ents, err := os.ReadDir(d)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	type f struct {
		name string
		t    time.Time
	}
	var fs []f
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".age") {
			continue
		}
		if i, err := e.Info(); err == nil {
			fs = append(fs, f{e.Name(), i.ModTime()})
		}
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].t.Before(fs[j].t) })
	var out []pulled
	size := 0
	for _, x := range fs {
		data, err := os.ReadFile(filepath.Join(d, x.name))
		if err != nil {
			continue
		}
		if size > 0 && size+len(data) > pullBatch {
			return out, true, nil
		}
		size += len(data)
		out = append(out, pulled{strings.TrimSuffix(x.name, ".age"), data, x.t})
	}
	return out, false, nil
}

// Ack löscht abgeholte Mails. Unbekannte IDs werden still übergangen.
func (b *Boxes) Ack(k [32]byte, ids []string) int {
	d := b.dir(k)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state(filepath.Base(d))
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

// remove löscht eine Datei und zieht ihre Größe ab. Nur unter b.mu.
func (b *Boxes) remove(st *boxState, path string) bool {
	i, err := os.Stat(path)
	if err != nil || os.Remove(path) != nil {
		return false
	}
	if strings.HasSuffix(path, ".age") {
		st.used -= i.Size()
		b.total -= i.Size()
	}
	return true
}

// Usage: belegte Bytes und Anzahl Mails.
func (b *Boxes) Usage(k [32]byte) (int64, int) {
	ents, _ := os.ReadDir(b.dir(k))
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

// Sweep löscht Mails älter als PullTTL und Postfächer, die seit pullGrace Tagen abgelaufen sind.
// Danach wird der Stand neu von der Platte gelesen, damit sich keine Zählfehler halten.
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
			if i, err := e.Info(); err == nil && e.Name() != "until" && now.Sub(i.ModTime()) > PullTTL {
				b.remove(st, filepath.Join(d, e.Name()))
			}
		}
	}
	b.idx = nil
	b.load()
}

// diskFree liefert die freien Bytes der Platte unter dir. Eine Variable, damit Tests sie ersetzen können.
var diskFree = func(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// diskSize liefert die Größe der Platte unter dir.
var diskSize = func(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Blocks * uint64(st.Bsize), nil
}

// writeFileAtomic schreibt über eine Zwischendatei, damit nie eine halbe Mail sichtbar ist.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
