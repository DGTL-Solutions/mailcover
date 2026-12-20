package main

// Pull: Mails an Pull-Aliasse gehen nicht weiter, sondern werden beim Empfang im Speicher an den
// Pull-Schlüssel des Kontos verschlüsselt (age, ssh-ed25519) und erst dann geschrieben. Auf der Platte
// liegt nur Chiffretext, höchstens PullTTL lang; abgeholt und mit ack gelöscht wird über SSH.
//
// Postfach: Jedes Konto hat eine feste Postfach-Kennung box = KDF(Konto-ID). Sie steht im Ziel der
// Pull-Aliasse ("pull:<box>"). Der Ordner heißt HMAC(dk, box), darin "until" (bezahlt bis, Tage seit
// 1970), "key" (Pull-Schlüssel, hex) und die Mails als <id>.age. Ein anderes Konto mit demselben
// SSH-Schlüssel hat eine andere box, kommt also nie an dieses Postfach. Den Schlüssel kann das Konto
// wechseln (pullkey), die Aliasse bleiben.
//
// Gegen Vollspammen: Jedes bezahlte Postfach hat einen garantierten Boden (pullFloor). Darüber wächst
// es bis Quota nur aus dem gemeinsamen Rest, und nur solange allen anderen bezahlten Postfächern ihr
// Boden frei bleibt. Verkauft wird Pull nur, solange alle Böden zusammen höchstens die halbe
// Kapazität belegen (CanSell). Gezählt wird belegter Plattenplatz (Blöcke), nicht Dateigröße.

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
)

const (
	pullPrefix  = "pull:"
	PullTTL     = 72 * time.Hour
	pullQuota   = 200 << 20 // je Postfach
	pullGrace   = 30        // Tage nach Ablauf, dann wird der Ordner gelöscht
	pullCredits = 20        // im Pull-Jahr enthaltene Aliasse
	pullDays    = 365
	pullReserve = 2 << 30   // so viel bleibt auf der Pull-Platte immer frei, gehört zu keinem Postfach
	pullFloor   = 30 << 20  // eine Mail in voller Größe (25 MB) passt immer
	pullPerIP   = 100 << 20 // je Absender-IP (IPv6 je /64) und Stunde in Pull-Postfächer
	pullPulls   = 2         // gleichzeitige pull-Abrufe insgesamt, je Postfach einer
)

// Frist für pull: Ohne Fortschritt nach pullIdle Schluss, sonst nach pullMax. Atomar, weil Tests sie
// kürzer stellen und Server-Goroutinen einen Test überdauern können.
var pullIdle, pullMax atomic.Int64 // Nanosekunden

func init() {
	pullIdle.Store(int64(time.Minute))
	pullMax.Store(int64(10 * time.Minute))
}

var (
	errNeedEd25519 = errors.New("pull needs an ed25519 key: ssh-keygen -t ed25519 -f ~/.ssh/mailcover")
	errBoxFull     = errors.New("mailbox full, pull first")
	errBoxExpired  = errors.New("mailbox expired")
	errBoxNoKey    = errors.New("mailbox has no key")
	errDiskFull    = errors.New("pull disk full")
	errPullBusy    = errors.New("a pull is already running, try again in a minute")
)

func isPull(target string) bool { return strings.HasPrefix(target, pullPrefix) }

// pullBox ist die feste Postfach-Kennung eines Kontos.
func pullBox(acct [32]byte) string { return hex.EncodeToString(kdf(acct[:], "pullbox", 16)) }

func pullTarget(acct [32]byte) string { return pullPrefix + pullBox(acct) }

func boxFromTarget(target string) (string, bool) {
	box := strings.TrimPrefix(target, pullPrefix)
	if b, err := hex.DecodeString(box); !isPull(target) || err != nil || len(b) != 16 {
		return "", false
	}
	return box, true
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

// boxDir ist der Ordnername eines Postfachs.
func (db *DB) boxDir(box string) string {
	db.mu.RLock()
	m := hmac.New(sha256.New, db.dk)
	db.mu.RUnlock()
	m.Write([]byte("mailcover/v2/box"))
	m.Write([]byte(box))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// alloc schätzt den belegten Plattenplatz einer Datei: auf 4 KiB gerundet plus ein Block Verwaltung.
func alloc(n int64) int64 { return (n+4095)&^4095 + 4096 }

// Boxes verwaltet die Postfächer unter Dir.
type Boxes struct {
	Dir   string
	DB    *DB
	Quota int64 // je Postfach, 0 = pullQuota
	Floor int64 // garantiert je Postfach, 0 = pullFloor
	Cap   int64 // für Pull nutzbar, 0 = Plattengröße minus pullReserve

	mu    sync.Mutex
	idx   map[string]*boxState // Ordnername -> Stand, beim ersten Zugriff von der Platte gelesen
	total int64
	pulls int
}

type boxState struct {
	used     int64 // belegt, inklusive reservierter Schreibvorgänge
	inflight int64 // davon reserviert, aber noch nicht auf der Platte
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

// Sync bringt Ablauf und Schlüssel des Postfachs auf den Stand des Kontos und legt es an.
// Wird nach jedem Einlösen und bei jedem Pull-Befehl aufgerufen, ein Fehler heilt sich so beim
// nächsten Mal. Ein leerer Schlüssel nimmt ihn weg (Gerät gesperrt): dann wartet Post (4xx).
func (b *Boxes) Sync(box string, key [32]byte, until uint32) error {
	name := b.DB.boxDir(box)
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

// State: bezahlt und mit Schlüssel? Für route, damit abgelaufen wie unbekannt aussieht.
func (b *Boxes) State(box string, now time.Time) error {
	name := b.DB.boxDir(box)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state(name)
	switch {
	case st.until < uint32(now.Unix()/86400):
		return errBoxExpired
	case st.key == ([32]byte{}):
		return errBoxNoKey
	}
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

// Store verschlüsselt msg an den Schlüssel des Postfachs und legt es ab. msg wird danach gelöscht.
func (b *Boxes) Store(box string, msg []byte, now time.Time) error {
	defer clear(msg)
	name := b.DB.boxDir(box)
	d := filepath.Join(b.Dir, name)
	today := uint32(now.Unix() / 86400)
	b.mu.Lock()
	st := b.state(name)
	until, key := st.until, st.key
	b.mu.Unlock()
	if until < today {
		return errBoxExpired
	}
	if key == ([32]byte{}) {
		return errBoxNoKey
	}
	ct, err := ageEncrypt(sshWire(key), msg)
	if err != nil {
		return err
	}
	n := alloc(int64(len(ct)))

	// Platz unter der Sperre reservieren, geschrieben wird ohne sie
	b.mu.Lock()
	quota, floor := b.limits()
	switch {
	case st.used+n > quota:
		b.mu.Unlock()
		return errBoxFull
	case st.used+n <= floor:
		// garantiert
	case b.total+n+b.reservedFor(name, today, floor) > b.Cap:
		b.mu.Unlock()
		return errDiskFull
	}
	// Letzte Sicherung, falls die Platte anders voll ist als gedacht
	if free, err := diskFree(b.Dir); err != nil || free < uint64(n)+pullReserve/4 {
		b.mu.Unlock()
		return errDiskFull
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
	defer b.mu.Unlock()
	st.inflight -= n
	if err != nil {
		os.Remove(path) // nicht sicher auf der Platte: 4xx, der Absender versucht es noch einmal
		st.used -= n
		b.total -= n
	}
	return err
}

// progressWriter schreibt in Stücken und meldet jedes fertige Stück, damit die Frist von pull am
// Fortschritt hängt und nicht an der Größe einer Mail.
type progressWriter struct {
	w  io.Writer
	ok func()
}

func (p progressWriter) Write(b []byte) (int, error) {
	n := 0
	for len(b) > 0 {
		k, err := p.w.Write(b[:min(len(b), 32<<10)])
		n += k
		if err != nil {
			return n, err
		}
		p.ok()
		b = b[k:]
	}
	return n, nil
}

type pullEntry struct {
	ID   string
	Size int64
	Time time.Time
}

// Pull ruft fn für jede wartende Mail auf, älteste zuerst, eine nach der anderen von der Platte.
// Je Postfach läuft höchstens ein Abruf, insgesamt höchstens pullPulls. Älter als PullTTL wird
// nicht mehr geliefert, auch wenn das Aufräumen noch nicht lief.
func (b *Boxes) Pull(box string, now time.Time, fn func(e pullEntry, data []byte) error) error {
	name := b.DB.boxDir(box)
	d := filepath.Join(b.Dir, name)
	b.mu.Lock()
	st := b.state(name)
	if st.pulling || b.pulls >= pullPulls {
		b.mu.Unlock()
		return errPullBusy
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
	var list []pullEntry
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".age") {
			continue
		}
		if i, err := e.Info(); err == nil && now.Sub(i.ModTime()) <= PullTTL {
			list = append(list, pullEntry{strings.TrimSuffix(e.Name(), ".age"), i.Size(), i.ModTime()})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Time.Before(list[j].Time) })
	for _, e := range list {
		data, err := os.ReadFile(filepath.Join(d, e.ID+".age"))
		if err != nil {
			continue // inzwischen gelöscht
		}
		if err := fn(e, data); err != nil {
			return err
		}
	}
	return nil
}

// Ack löscht abgeholte Mails. Unbekannte IDs werden still übergangen.
func (b *Boxes) Ack(box string, ids []string) int {
	name := b.DB.boxDir(box)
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

// remove löscht eine Datei und zieht ihren Platz ab. Nur unter b.mu.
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

// Usage: Größe und Anzahl der wartenden Mails.
func (b *Boxes) Usage(box string) (int64, int) {
	ents, _ := os.ReadDir(filepath.Join(b.Dir, b.DB.boxDir(box)))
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
// Danach wird der Stand neu von der Platte gelesen, damit sich keine Zählfehler halten. Reservierte,
// noch nicht geschriebene Mails zählen mit.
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
			if e.Name() == "until" || e.Name() == "key" {
				continue
			}
			if i, err := e.Info(); err == nil && now.Sub(i.ModTime()) > PullTTL {
				b.remove(st, filepath.Join(d, e.Name()))
			}
		}
	}
	// Neu zählen, ohne die Zustände zu ersetzen: laufende Abrufe und Schreibvorgänge halten Zeiger darauf.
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

// writeFileAtomic schreibt über eine Zwischendatei mit eigenem Namen und fsync, damit nie eine halbe
// Datei sichtbar ist und gleichzeitige Schreiber sich nicht in die Quere kommen.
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
