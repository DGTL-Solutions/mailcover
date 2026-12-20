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
	pullQuota   = 50 << 20 // je Postfach: zwei Mails in voller Größe (25 MB)
	pullGrace   = 30       // Tage nach Ablauf, dann wird der Ordner gelöscht
	pullBatch   = 64 << 20 // höchstens so viel je pull
	pullCredits = 20       // im Pull-Jahr enthaltene Aliasse
	pullDays    = 365
	pullReserve = 2 << 30 // so viel bleibt auf der Pull-Platte immer frei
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
type Boxes struct {
	Dir   string
	DB    *DB
	Quota int64 // je Postfach, 0 = pullQuota
	mu    sync.Mutex
}

func (b *Boxes) dir(k [32]byte) string { return filepath.Join(b.Dir, b.DB.BoxID(k)) }

// Renew setzt das bezahlte Ende eines Postfachs und legt es an.
func (b *Boxes) Renew(k [32]byte, until uint32) error {
	d := b.dir(k)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(d, "until"), []byte(strconv.FormatUint(uint64(until), 10)))
}

func (b *Boxes) until(d string) uint32 {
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
	if int64(b.until(d)) < now.Unix()/86400 {
		return errBoxExpired
	}
	ct, err := ageEncrypt(sshWire(k), msg)
	clear(msg)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	quota := b.Quota
	if quota == 0 {
		quota = pullQuota
	}
	if used, _ := b.usage(d); used+int64(len(ct)) > quota {
		return errBoxFull
	}
	if free, err := diskFree(b.Dir); err != nil || free < pullReserve+uint64(len(ct)) {
		return errDiskFull
	}
	id := make([]byte, 16)
	rand.Read(id)
	return writeFileAtomic(filepath.Join(d, hex.EncodeToString(id)+".age"), ct)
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
	n := 0
	for _, id := range ids {
		if len(id) != 32 {
			continue
		}
		if _, err := hex.DecodeString(id); err != nil {
			continue
		}
		if os.Remove(filepath.Join(d, id+".age")) == nil {
			n++
		}
	}
	return n
}

// Usage: belegte Bytes und Anzahl Mails.
func (b *Boxes) Usage(k [32]byte) (int64, int) {
	return b.usage(b.dir(k))
}

func (b *Boxes) usage(d string) (int64, int) {
	ents, _ := os.ReadDir(d)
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
func (b *Boxes) Sweep(now time.Time) {
	boxes, _ := os.ReadDir(b.Dir)
	for _, bx := range boxes {
		d := filepath.Join(b.Dir, bx.Name())
		if !bx.IsDir() {
			continue
		}
		if int64(b.until(d))+pullGrace < now.Unix()/86400 {
			os.RemoveAll(d)
			continue
		}
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if i, err := e.Info(); err == nil && e.Name() != "until" && now.Sub(i.ModTime()) > PullTTL {
				os.Remove(filepath.Join(d, e.Name()))
			}
		}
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
