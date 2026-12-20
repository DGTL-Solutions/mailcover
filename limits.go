package main

// Everything that lives only in RAM: counters for limits, confirmation tokens and link codes.
// None of it goes to disk, a restart forgets it.

import (
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"time"
)

// window counts events per key in fixed time windows (hour, day). Keys are stored only as hashes.
type window struct {
	mu   sync.Mutex
	span time.Duration
	cur  int64
	n    map[[32]byte]int
}

func newWindow(span time.Duration) *window { return &window{span: span, n: map[[32]byte]int{}} }

// take counts an event if there is still room.
func (w *window) take(key string, max int) bool {
	if w.add(key, 0) >= max {
		return false
	}
	w.add(key, 1)
	return true
}

// peek reads the counter without creating an entry.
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

// add increases the counter by d and returns the new value.
func (w *window) add(key string, d int) int {
	k := sha256.Sum256([]byte(key))
	now := time.Now().UnixNano() / int64(w.span)
	w.mu.Lock()
	defer w.mu.Unlock()
	if now != w.cur {
		w.cur, w.n = now, map[[32]byte]int{}
	}
	w.n[k] = max(w.n[k]+d, 0) // do not carry a refund from the previous window into the new one
	if w.n[k] == 0 {
		delete(w.n, k)
		return 0
	}
	return w.n[k]
}

// budget hands out memory for mails being delivered, slots by size.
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

// ---------- Confirmation and devices ----------

type pending struct {
	acct   [32]byte
	issuer [4]byte // link codes only
	code   string
	exp    time.Time
}

// Codes holds open confirmation tokens (verify) and link codes (link). Single use.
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

// NewVerify creates a token (16 bytes) and a subject code (10 characters), at most 2 open per account.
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

// PeekVerify returns an open token without consuming it.
func (c *Codes) PeekVerify(token string) (pending, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.verify[token]
	return p, ok && time.Now().Before(p.exp)
}

// HasVerify reports whether a token is open (for RCPT).
func (c *Codes) HasVerify(token string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.verify[token]
	return ok && time.Now().Before(p.exp)
}

// TakeVerify consumes a token, whether or not the mail passes afterwards.
func (c *Codes) TakeVerify(token string) (pending, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.verify[token]
	delete(c.verify, token)
	return p, ok && time.Now().Before(p.exp)
}

// NewLink creates a 64-bit code valid for 10 minutes.
// issuer is the device that issues it: if that device is revoked, the code is no longer valid.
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
