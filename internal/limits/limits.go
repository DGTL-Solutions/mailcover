// Package limits keeps in-memory rate limit counters, confirmation tokens and link codes.
package limits

// Everything that lives only in RAM: counters for limits, confirmation tokens and link codes.
// None of it goes to disk, a restart forgets it.

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/store"
)

// Window counts events per key in fixed time windows (hour, day). Keys are stored only as hashes.
type Window struct {
	mu   sync.Mutex
	span time.Duration
	cur  int64
	n    map[[32]byte]int
}

func NewWindow(span time.Duration) *Window { return &Window{span: span, n: map[[32]byte]int{}} }

// Take counts an event if there is still room. Check and count happen under one lock, so parallel callers
// cannot all pass the check before any of them counts.
func (w *Window) Take(key string, max int) bool {
	_, ok := w.take(sha256.Sum256([]byte(key)), max)
	return ok
}

func (w *Window) take(k [32]byte, max int) (int64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now().UnixNano() / int64(w.span)
	if now != w.cur {
		w.cur, w.n = now, map[[32]byte]int{}
	}
	if w.n[k] >= max {
		return now, false
	}
	w.n[k]++
	return now, true
}

var (
	ErrAliasLimit   = errors.New("20 new aliases per day, try again tomorrow")
	ErrAttemptLimit = errors.New("60 alias attempts per day, try again tomorrow")
)

// Keep the attempt budgets separate so a stale API token cannot block SSH.
type AliasSource string

const (
	API AliasSource = "api"
	SSH AliasSource = "ssh"
)

// NewAlias reserves one of the account's 20 slots across SSH, Tor and HTTPS.
// Bound failed work too, without holding the counter lock during creation.
func (w *Window) NewAlias(source AliasSource, acct [32]byte, create func() (string, error)) (string, error) {
	if !w.Take("try:"+string(source)+":"+string(acct[:]), 60) {
		return "", ErrAttemptLimit
	}
	k := sha256.Sum256([]byte("new:" + string(acct[:])))
	day, ok := w.take(k, 20)
	if !ok {
		return "", ErrAliasLimit
	}
	alias, err := create()
	if err != nil {
		w.mu.Lock()
		// A failure from yesterday must not refund a slot reserved today.
		if w.cur == day {
			w.n[k]--
		}
		w.mu.Unlock()
	}
	return alias, err
}

// Peek reads the counter without creating an entry.
func (w *Window) Peek(key string) int {
	k := sha256.Sum256([]byte(key))
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now().UnixNano() / int64(w.span)
	if now != w.cur {
		return 0
	}
	return w.n[k]
}

// Add increases the counter by d and returns the new value.
func (w *Window) Add(key string, d int) int {
	k := sha256.Sum256([]byte(key))
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now().UnixNano() / int64(w.span)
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

// ---------- Confirmation and devices ----------

type Pending struct {
	Acct   [32]byte
	issuer [4]byte // link codes only
	Code   string
	exp    time.Time
}

// Codes holds open confirmation tokens (verify) and link codes (link). Single use.
type Codes struct {
	mu     sync.Mutex
	verify map[string]Pending
	link   map[string]Pending
}

func NewCodes() *Codes {
	return &Codes{verify: map[string]Pending{}, link: map[string]Pending{}}
}

func RandB32(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return store.B32.EncodeToString(b)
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
		if p.Acct == acct {
			open++
		}
	}
	if open >= 2 {
		return "", "", false
	}
	token, code = RandB32(16), RandB32(7)[:10]
	c.verify[token] = Pending{Acct: acct, Code: code, exp: now.Add(30 * time.Minute)}
	return token, code, true
}

// PeekVerify returns an open token without consuming it.
func (c *Codes) PeekVerify(token string) (Pending, bool) {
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
func (c *Codes) TakeVerify(token string) (Pending, bool) {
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
	code := RandB32(8)[:13]
	c.link[code] = Pending{Acct: acct, issuer: issuer, exp: now.Add(10 * time.Minute)}
	return code
}

func (c *Codes) TakeLink(code string) ([32]byte, [4]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.link[code]
	delete(c.link, code)
	return p.Acct, p.issuer, ok && time.Now().Before(p.exp)
}
