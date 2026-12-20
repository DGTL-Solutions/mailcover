package main

// Alles, was nur im RAM lebt: Zähler für Grenzen, Bestätigungs-Token und Link-Codes.
// Nichts davon kommt auf die Platte, ein Neustart vergisst es.

import (
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"time"
)

// window zählt Ereignisse je Schlüssel in festen Zeitfenstern (Stunde, Tag). Schlüssel nur als Hash.
type window struct {
	mu   sync.Mutex
	span time.Duration
	cur  int64
	n    map[[32]byte]int
}

func newWindow(span time.Duration) *window { return &window{span: span, n: map[[32]byte]int{}} }

// take zählt ein Ereignis, wenn noch Platz ist.
func (w *window) take(key string, max int) bool {
	if w.add(key, 0) >= max {
		return false
	}
	w.add(key, 1)
	return true
}

// peek liest den Zähler, ohne einen Eintrag anzulegen.
func (w *window) peek(key string) int {
	k := sha256.Sum256([]byte(key))
	now := time.Now().UnixNano() / int64(w.span)
	w.mu.Lock()
	defer w.mu.Unlock()
	if now != w.cur {
		return 0
	}
	return w.n[k]
}

// add erhöht den Zähler um d und liefert den neuen Stand.
func (w *window) add(key string, d int) int {
	k := sha256.Sum256([]byte(key))
	now := time.Now().UnixNano() / int64(w.span)
	w.mu.Lock()
	defer w.mu.Unlock()
	if now != w.cur {
		w.cur, w.n = now, map[[32]byte]int{}
	}
	w.n[k] = max(w.n[k]+d, 0) // Rückgabe aus dem vorigen Fenster nicht ins neue übertragen
	if w.n[k] == 0 {
		delete(w.n, k)
		return 0
	}
	return w.n[k]
}

// budget verteilt Speicher für Mails in Zustellung, Plätze nach Größe.
type budget struct {
	mu   sync.Mutex
	free int64
}

func (b *budget) take(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.free {
		return false
	}
	b.free -= n
	return true
}

func (b *budget) give(n int64) {
	b.mu.Lock()
	b.free += n
	b.mu.Unlock()
}

// busySet erlaubt je Schlüssel nur einen gleichzeitigen Vorgang (z. B. je Zieladresse).
type busySet struct {
	mu sync.Mutex
	m  map[[32]byte]bool
}

func (b *busySet) claim(key string) bool {
	k := sha256.Sum256([]byte(key))
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[[32]byte]bool{}
	}
	if b.m[k] {
		return false
	}
	b.m[k] = true
	return true
}

// wait wartet bis zu d auf den Platz. So sieht ein Absender nicht, ob gerade eine andere Mail an
// dasselbe Ziel unterwegs ist (das würde verraten, dass zwei Aliasse dasselbe Ziel haben).
func (b *busySet) wait(key string, d time.Duration) bool {
	end := time.Now().Add(d)
	for !b.claim(key) {
		if time.Now().After(end) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
	return true
}

func (b *busySet) release(key string) {
	k := sha256.Sum256([]byte(key))
	b.mu.Lock()
	delete(b.m, k)
	b.mu.Unlock()
}

// ---------- Bestätigung und Geräte ----------

type pending struct {
	acct   [32]byte
	issuer [4]byte // nur Link-Codes
	code   string
	exp    time.Time
}

// Codes hält offene Bestätigungs-Token (verify) und Link-Codes (link). Einmal benutzbar.
type Codes struct {
	mu     sync.Mutex
	verify map[string]pending
	link   map[string]pending
}

func NewCodes() *Codes {
	return &Codes{verify: map[string]pending{}, link: map[string]pending{}}
}

func randB32(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return b32.EncodeToString(b)
}

func (c *Codes) sweep(now time.Time) {
	for k, p := range c.verify {
		if now.After(p.exp) {
			delete(c.verify, k)
		}
	}
	for k, p := range c.link {
		if now.After(p.exp) {
			delete(c.link, k)
		}
	}
}

// NewVerify legt Token (16 Byte) und Betreff-Code (10 Zeichen) an, höchstens 2 offen je Konto.
func (c *Codes) NewVerify(acct [32]byte) (token, code string, ok bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now)
	open := 0
	for _, p := range c.verify {
		if p.acct == acct {
			open++
		}
	}
	if open >= 2 {
		return "", "", false
	}
	token, code = randB32(16), randB32(7)[:10]
	c.verify[token] = pending{acct: acct, code: code, exp: now.Add(30 * time.Minute)}
	return token, code, true
}

// PeekVerify liefert ein offenes Token, ohne es zu verbrauchen.
func (c *Codes) PeekVerify(token string) (pending, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.verify[token]
	return p, ok && time.Now().Before(p.exp)
}

// HasVerify sagt, ob ein Token offen ist (für RCPT).
func (c *Codes) HasVerify(token string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.verify[token]
	return ok && time.Now().Before(p.exp)
}

// TakeVerify verbraucht ein Token, egal ob die Mail danach besteht.
func (c *Codes) TakeVerify(token string) (pending, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.verify[token]
	delete(c.verify, token)
	return p, ok && time.Now().Before(p.exp)
}

// NewLink legt einen Code mit 64 Bit für 10 Minuten an.
// issuer ist das Gerät, das ihn ausgibt: wird es gesperrt, gilt der Code nicht mehr.
func (c *Codes) NewLink(acct [32]byte, issuer [4]byte) string {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now)
	code := randB32(8)[:13]
	c.link[code] = pending{acct: acct, issuer: issuer, exp: now.Add(10 * time.Minute)}
	return code
}

func (c *Codes) TakeLink(code string) ([32]byte, [4]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.link[code]
	delete(c.link, code)
	return p.acct, p.issuer, ok && time.Now().Before(p.exp)
}
