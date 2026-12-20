// Package pay sells vouchers for Monero: prices, wallet queries, payment checks and admin vouchers.
package pay

// Vouchers and payment. buy stores nothing: the voucher itself carries package and randomness, from it
// come the payment ID and the integrated address. redeem asks both wallets and counts only what both report.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DGTL-Solutions/mailcover/internal/limits"
	"github.com/DGTL-Solutions/mailcover/internal/store"
)

const (
	MinConf      = 3 // enough for these amounts: a double spend would need a targeted reorg
	blocksPerDay = 720
	redeemDays   = 90
	maxLag       = 10 // a wallet may lag this many blocks (about 20 minutes) behind the other
)

// Pre-euro vouchers remain redeemable at their original XMR prices.
var packages = []uint32{20, 100}

// PkgPull is the pull year: pull.Days days of pull and pull.Credits aliases. In the price list "pull:<xmr>".
const PkgPull uint32 = 1

var (
	errNotReady = errors.New("payments are not checked right now, try again in a few minutes")
	errNotPaid  = errors.New("not paid yet (payments count after 3 confirmations, about 6 minutes)")
	errExpired  = errors.New("this voucher has expired (90 days after payment)")
	errVoucher  = errors.New("not a valid voucher")
)

// Prices in piconero per package. Prev stays valid until PrevUntil, the lower price counts.
type Prices struct {
	Now, Prev map[uint32]uint64
	PrevUntil time.Time
}

// ParsePrices reads "20:0.015,100:0.045" (XMR).
func ParsePrices(s string) (map[uint32]uint64, error) {
	m := map[uint32]uint64{}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			return nil, fmt.Errorf("price %q: package:xmr expected", part)
		}
		n, err := uint64(PkgPull), error(nil)
		if k != "pull" {
			if n, err = strconv.ParseUint(k, 10, 32); err != nil || n == uint64(PkgPull) {
				return nil, fmt.Errorf("package %q", k)
			}
		}
		pico, err := parseXMR(v)
		if err != nil {
			return nil, err
		}
		m[uint32(n)] = pico
	}
	for _, p := range packages {
		if m[p] == 0 {
			return nil, fmt.Errorf("price for %d missing", p)
		}
	}
	return m, nil
}

func parseXMR(s string) (uint64, error) {
	whole, frac, _ := strings.Cut(strings.TrimSpace(s), ".")
	if len(frac) > 12 || whole == "" {
		return 0, fmt.Errorf("amount %q", s)
	}
	frac += strings.Repeat("0", 12-len(frac))
	w, err1 := strconv.ParseUint(whole, 10, 32)
	f, err2 := strconv.ParseUint(frac, 10, 64)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("amount %q", s)
	}
	return w*1e12 + f, nil
}

func FormatXMR(p uint64) string {
	s := fmt.Sprintf("%d.%012d", p/1e12, p%1e12)
	return strings.TrimRight(strings.TrimRight(s, "0"), ".")
}

func (p *Prices) price(pkg uint32, now time.Time) uint64 {
	v := p.Now[pkg]
	if old := p.Prev[pkg]; old != 0 && old < v && now.Before(p.PrevUntil) {
		v = old
	}
	return v
}

// Pay connects vouchers with two wallets.
type Pay struct {
	Address  string // own standard address
	Net      moneroNet
	Prices   Prices
	Euro     *EuroPrices
	Wallets  [2]*Wallet
	AdminPub ed25519.PublicKey // for admin vouchers, nil = none

	mu   sync.Mutex
	view *walletView // last query of both wallets, shared by all redemptions
}

// viewFor: how long a query of both wallets is valid for every redemption, including those that arrive
// during the query. Many made-up vouchers (SSH keys cost nothing over Tor) thus load the wallets
// no more than one, and the wallet still does not learn which payment ID is asked for.
// 20 seconds old is harmless: a payment only counts after 3 confirmations anyway, about 6 minutes.
const viewFor = 20 * time.Second

// walletView is one query of both wallets: heights and the matching payments since since.
type walletView struct {
	at        time.Time
	done      chan struct{} // closed once hs, agreed, confirmed and err are set
	hs        [2]uint64
	agreed    []Payment // from 1 confirmation (for Progress)
	confirmed []Payment // from MinConf confirmations (prefix of agreed, for Check)
	err       error
}

// DropView discards the shared wallet query, so the next check asks both wallets again.
// Only tests use it: in production minutes pass between payment and redemption.
func (p *Pay) DropView() {
	p.mu.Lock()
	p.view = nil
	p.mu.Unlock()
}

// wallets returns a query at most viewFor old. A failed one is not kept.
func (p *Pay) wallets(ctx context.Context) (*walletView, error) {
	p.mu.Lock()
	v := p.view
	if v == nil || time.Since(v.at) > viewFor || v.failed() {
		v = &walletView{at: time.Now(), done: make(chan struct{})}
		p.view = v
		go v.fetch(p.Wallets)
	}
	p.mu.Unlock()
	select {
	case <-v.done:
		return v, v.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (v *walletView) failed() bool {
	select {
	case <-v.done:
		return v.err != nil
	default:
		return false
	}
}

// fetch runs without the context of the session that triggers it: if that session aborts, the other
// waiters still get their answer. Both wallets are queried at the same time.
func (v *walletView) fetch(ws [2]*Wallet) {
	defer close(v.done)
	ctx, cancel := context.WithTimeout(context.Background(), viewFor)
	defer cancel()
	if v.err = runBoth(ctx, func(ctx context.Context, i int) error {
		var err error
		v.hs[i], err = ws[i].Height(ctx)
		return err
	}); v.err != nil {
		return
	}
	// Twice as far back as the deadline, so an old first payment is reliably noticed
	since, lo := uint64(0), min(v.hs[0], v.hs[1])
	if back := uint64(2 * redeemDays * blocksPerDay); lo > back {
		since = lo - back
	}
	var ps [2][]Payment
	if v.err = runBoth(ctx, func(ctx context.Context, i int) error {
		var err error
		ps[i], err = ws[i].Payments(ctx, since)
		return err
	}); v.err != nil {
		return
	}
	v.agreed = agreed(ps[0], ps[1], v.hs[0], v.hs[1], 1)
	n := 0
	for n < len(v.agreed) && lo-v.agreed[n].Height >= MinConf {
		n++
	}
	v.confirmed = v.agreed[:n]
}

// runBoth calls fn for both wallets at the same time. On the first error the other one is canceled.
func runBoth(ctx context.Context, fn func(context.Context, int) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var firstErr error
	var once sync.Once
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() {
			if err := fn(ctx, i); err != nil {
				once.Do(func() { firstErr = err })
				cancel()
			}
		})
	}
	wg.Wait()
	return firstErr
}

// Quote creates a voucher with payment address and amount. Nothing is stored.
func (p *Pay) Quote(pkg uint32) (voucher, addr string, amount uint64, err error) {
	if pkg == PkgPull {
		amount = p.Prices.Now[pkg]
		if amount == 0 {
			return "", "", 0, errors.New("pull is not on sale yet")
		}
		voucher = "p-" + limits.RandB32(16)
	} else {
		voucher, amount, err = p.euroQuote(pkg)
		if err != nil {
			return "", "", 0, err
		}
	}
	addr, err = IntegratedAddress(p.Address, p.Net, store.PaymentID(voucher))
	return voucher, addr, amount, err
}

// voucherPackage reads the package from a paid voucher.
func voucherPackage(v string) (uint32, bool) {
	head, rnd, ok := strings.Cut(v, "-")
	if !ok || len(rnd) != 26 || !strings.HasPrefix(head, "g") && head != "p" {
		return 0, false
	}
	if _, err := store.B32.DecodeString(rnd); err != nil {
		return 0, false
	}
	if head == "p" {
		return PkgPull, true
	}
	n, err := strconv.ParseUint(head[1:], 10, 32)
	for _, p := range packages {
		if err == nil && uint32(n) == p {
			return p, true
		}
	}
	return 0, false
}

// Check asks both wallets. Result: credits and amount paid, or why not.
func (p *Pay) Check(ctx context.Context, voucher string, now time.Time) (uint32, uint64, error) {
	if strings.HasPrefix(voucher, "a-") {
		return p.checkAdmin(voucher, now)
	}
	var pkg uint32
	var price, until uint64
	if strings.HasPrefix(voucher, "m-") {
		var err error
		pkg, price, until, err = p.Euro.open(voucher)
		if err != nil {
			return 0, 0, err
		}
	} else {
		var ok bool
		pkg, ok = voucherPackage(voucher)
		if !ok {
			return 0, 0, errVoucher
		}
		price = p.Prices.price(pkg, now)
	}
	v, err := p.scan(ctx)
	if err != nil {
		return 0, 0, err
	}
	lo := min(v.hs[0], v.hs[1])
	sum, first := paidFor(v.confirmed, store.PaymentID(voucher))
	if sum == 0 {
		return 0, 0, errNotPaid
	}
	if lo > first+redeemDays*blocksPerDay {
		return 0, 0, errExpired
	}
	// Payments completed within the quote window keep the quoted price
	// even on late redemption or during a rate outage.
	if until != 0 && lo > until {
		onTime, _ := paidFor(v.confirmed[:sort.Search(len(v.confirmed), func(i int) bool { return v.confirmed[i].Height > until })], store.PaymentID(voucher))
		if onTime < price {
			price, err = p.Euro.amount(pkg, now)
			if err != nil {
				return 0, 0, err
			}
		}
	}
	if price == 0 {
		return 0, 0, errVoucher // package not on sale, e.g. pull without a price
	}
	if sum < price {
		return 0, 0, fmt.Errorf("received %s XMR of %s, pay the rest to the same address", FormatXMR(sum), FormatXMR(price))
	}
	return pkg, sum, nil
}

// scan returns the shared query of both wallets (see viewFor) if neither is lagging.
func (p *Pay) scan(ctx context.Context) (*walletView, error) {
	if p.Wallets[0] == nil || p.Wallets[1] == nil {
		return nil, errNotReady
	}
	v, err := p.wallets(ctx)
	if err != nil {
		return nil, errNotReady
	}
	// If a wallet lags (its node is down), it misses new payments and the deadline
	// would stand still. Then "not ready", never "not paid".
	if max(v.hs[0], v.hs[1])-min(v.hs[0], v.hs[1]) > maxLag {
		return nil, errNotReady
	}
	return v, nil
}

// Progress tells how far the payment for a voucher is: 0 = not in any block yet,
// otherwise the confirmations of the most recent payment both wallets see identically. Display only,
// a voucher becomes valid only through Check.
func (p *Pay) Progress(ctx context.Context, voucher string) (uint64, error) {
	v, err := p.scan(ctx)
	if err != nil {
		return 0, err
	}
	lo, id := min(v.hs[0], v.hs[1]), store.PaymentID(voucher)
	var conf uint64
	for _, x := range v.agreed {
		if x.PaymentID == id && (conf == 0 || lo-x.Height < conf) {
			conf = lo - x.Height
		}
	}
	return conf, nil
}

// ---------- Admin vouchers ----------
//
//	a-<base32( credits(2) ‖ expiry in days since 1970(4) ‖ random(16) ‖ Ed25519 signature(64) )>
//
// Signed on the Mac, the VM only knows the public key.

const (
	adminCtx     = "mailcover admin voucher v1\x00"
	MaxAdminDays = 90
)

func SignAdminVoucher(priv ed25519.PrivateKey, credits uint16, expires time.Time) string {
	b := binary.BigEndian.AppendUint16(nil, credits)
	b = binary.BigEndian.AppendUint32(b, uint32(expires.Unix()/86400))
	r := make([]byte, 16)
	rand.Read(r)
	b = append(b, r...)
	b = append(b, ed25519.Sign(priv, append([]byte(adminCtx), b...))...)
	return "a-" + store.B32.EncodeToString(b)
}

func (p *Pay) checkAdmin(v string, now time.Time) (uint32, uint64, error) {
	enc := strings.TrimPrefix(v, "a-")
	raw, err := store.B32.DecodeString(enc)
	// Only the one canonical spelling: Base32 ignores the unused bits in the last character,
	// otherwise there would be four spellings of the same voucher and each would be redeemed separately.
	if err != nil || len(raw) != 22+64 || p.AdminPub == nil || store.B32.EncodeToString(raw) != enc {
		return 0, 0, errVoucher
	}
	body, sig := raw[:22], raw[22:]
	if !ed25519.Verify(p.AdminPub, append([]byte(adminCtx), body...), sig) {
		return 0, 0, errVoucher
	}
	exp := int64(binary.BigEndian.Uint32(body[2:])) * 86400
	if exp < now.Unix() {
		return 0, 0, errExpired
	}
	// None may be valid longer than MaxAdminDays: used vouchers are forgotten after 5 months
	if exp > now.Unix()+MaxAdminDays*86400 {
		return 0, 0, errVoucher
	}
	return uint32(binary.BigEndian.Uint16(body)), 0, nil
}

func ParseEd25519Pub(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("public voucher key: 32 bytes base64 expected")
	}
	return ed25519.PublicKey(b), nil
}
