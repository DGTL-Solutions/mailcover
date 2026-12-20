package main

// Gutscheine und Bezahlung. buy speichert nichts: Der Gutschein selbst trägt Paket und Zufall, aus ihm
// entstehen Zahl-ID und integrierte Adresse. redeem fragt beide Wallets und zählt nur, was beide melden.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	minConf      = 3 // reicht bei diesen Beträgen: ein Doppelausgeben bräuchte einen gezielten Reorg
	blocksPerDay = 720
	redeemDays   = 90
)

var packages = []uint32{20, 100}

// pkgPull ist das Pull-Jahr: pullDays Tage Pull und pullCredits Aliasse. Im Preis "pull:<xmr>".
const pkgPull uint32 = 1

var (
	errNotReady = errors.New("payments are not checked right now, try again in a few minutes")
	errNotPaid  = errors.New("not paid yet (payments count after 3 confirmations, about 6 minutes)")
	errExpired  = errors.New("this voucher has expired (90 days after payment)")
	errVoucher  = errors.New("not a valid voucher")
)

// Prices in Piconero je Paket. Prev gilt bis PrevUntil weiter, der niedrigere Preis zählt.
type Prices struct {
	Now, Prev map[uint32]uint64
	PrevUntil time.Time
}

// ParsePrices liest "20:0.015,100:0.045" (XMR).
func ParsePrices(s string) (map[uint32]uint64, error) {
	m := map[uint32]uint64{}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			return nil, fmt.Errorf("preis %q: paket:xmr erwartet", part)
		}
		n, err := uint64(pkgPull), error(nil)
		if k != "pull" {
			if n, err = strconv.ParseUint(k, 10, 32); err != nil || n == uint64(pkgPull) {
				return nil, fmt.Errorf("paket %q", k)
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
			return nil, fmt.Errorf("preis für %d fehlt", p)
		}
	}
	return m, nil
}

func parseXMR(s string) (uint64, error) {
	whole, frac, _ := strings.Cut(strings.TrimSpace(s), ".")
	if len(frac) > 12 || whole == "" {
		return 0, fmt.Errorf("betrag %q", s)
	}
	frac += strings.Repeat("0", 12-len(frac))
	w, err1 := strconv.ParseUint(whole, 10, 32)
	f, err2 := strconv.ParseUint(frac, 10, 64)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("betrag %q", s)
	}
	return w*1e12 + f, nil
}

func fmtXMR(p uint64) string {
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

// Pay verbindet Gutscheine mit zwei Wallets.
type Pay struct {
	Address  string // eigene Standardadresse
	Net      moneroNet
	Prices   Prices
	Wallets  [2]*Wallet
	AdminPub ed25519.PublicKey // für Admin-Gutscheine, nil = keine
}

// Quote erzeugt einen Gutschein mit Zahladresse und Betrag. Gespeichert wird nichts.
func (p *Pay) Quote(pkg uint32) (voucher, addr string, amount uint64, err error) {
	if p.Prices.Now[pkg] == 0 {
		return "", "", 0, errors.New("packages: 20 or 100")
	}
	voucher = fmt.Sprintf("g%d-%s", pkg, randB32(16))
	if pkg == pkgPull {
		voucher = "p-" + randB32(16)
	}
	addr, err = integratedAddress(p.Address, p.Net, paymentID(voucher))
	return voucher, addr, p.Prices.Now[pkg], err
}

// voucherPackage liest das Paket aus einem bezahlten Gutschein.
func voucherPackage(v string) (uint32, bool) {
	head, rnd, ok := strings.Cut(v, "-")
	if !ok || len(rnd) != 26 || !strings.HasPrefix(head, "g") && head != "p" {
		return 0, false
	}
	if _, err := b32.DecodeString(rnd); err != nil {
		return 0, false
	}
	if head == "p" {
		return pkgPull, true
	}
	n, err := strconv.ParseUint(head[1:], 10, 32)
	for _, p := range packages {
		if err == nil && uint32(n) == p {
			return p, true
		}
	}
	return 0, false
}

// Check fragt beide Wallets. Ergebnis: Guthaben und gezahlter Betrag, oder warum nicht.
func (p *Pay) Check(ctx context.Context, voucher string, now time.Time) (uint32, uint64, error) {
	if strings.HasPrefix(voucher, "a-") {
		return p.checkAdmin(voucher, now)
	}
	pkg, ok := voucherPackage(voucher)
	if !ok {
		return 0, 0, errVoucher
	}
	hs, ps, err := p.scan(ctx)
	if err != nil {
		return 0, 0, err
	}
	lo := min(hs[0], hs[1])
	sum, first := paidFor(agreed(ps[0], ps[1], hs[0], hs[1], minConf), paymentID(voucher))
	if sum == 0 {
		return 0, 0, errNotPaid
	}
	if lo > first+redeemDays*blocksPerDay {
		return 0, 0, errExpired
	}
	price := p.Prices.price(pkg, now)
	if price == 0 {
		return 0, 0, errVoucher // Paket nicht im Verkauf, etwa Pull ohne Preis
	}
	if sum < price {
		return 0, 0, fmt.Errorf("received %s XMR of %s, pay the rest to the same address", fmtXMR(sum), fmtXMR(price))
	}
	return pkg, sum, nil
}

// scan holt Höhe und Zahlungseingänge beider Wallets.
func (p *Pay) scan(ctx context.Context) (hs [2]uint64, ps [2][]Payment, err error) {
	for i, w := range p.Wallets {
		if w == nil {
			return hs, ps, errNotReady
		}
		h, err := w.Height(ctx)
		if err != nil {
			return hs, ps, errNotReady
		}
		hs[i] = h
	}
	lo := min(hs[0], hs[1])
	// Doppelt so weit zurück wie die Frist, damit eine alte erste Zahlung sicher auffällt
	since := uint64(0)
	if back := uint64(2 * redeemDays * blocksPerDay); lo > back {
		since = lo - back
	}
	for i, w := range p.Wallets {
		list, err := w.Payments(ctx, since)
		if err != nil {
			return hs, ps, errNotReady
		}
		ps[i] = list
	}
	return hs, ps, nil
}

// Progress sagt, wie weit die Zahlung zu einem Gutschein ist: 0 = noch in keinem Block,
// sonst die Bestätigungen der jüngsten Zahlung, die beide Wallets gleich sehen. Nur zur Anzeige,
// gültig wird ein Gutschein allein über Check.
func (p *Pay) Progress(ctx context.Context, voucher string) (uint64, error) {
	hs, ps, err := p.scan(ctx)
	if err != nil {
		return 0, err
	}
	lo, id := min(hs[0], hs[1]), paymentID(voucher)
	var conf uint64
	for _, x := range agreed(ps[0], ps[1], hs[0], hs[1], 1) {
		if x.PaymentID == id && (conf == 0 || lo-x.Height < conf) {
			conf = lo - x.Height
		}
	}
	return conf, nil
}

// ---------- Admin-Gutscheine ----------
//
//	a-<base32( Guthaben(2) ‖ Ablauf in Tagen seit 1970(4) ‖ Zufall(16) ‖ Ed25519-Signatur(64) )>
//
// Signiert auf dem Mac, die VM kennt nur den öffentlichen Schlüssel.

const (
	adminCtx     = "mailcover admin voucher v1\x00"
	maxAdminDays = 90
)

func SignAdminVoucher(priv ed25519.PrivateKey, credits uint16, expires time.Time) string {
	b := binary.BigEndian.AppendUint16(nil, credits)
	b = binary.BigEndian.AppendUint32(b, uint32(expires.Unix()/86400))
	r := make([]byte, 16)
	rand.Read(r)
	b = append(b, r...)
	b = append(b, ed25519.Sign(priv, append([]byte(adminCtx), b...))...)
	return "a-" + b32.EncodeToString(b)
}

func (p *Pay) checkAdmin(v string, now time.Time) (uint32, uint64, error) {
	enc := strings.TrimPrefix(v, "a-")
	raw, err := b32.DecodeString(enc)
	// Nur die eine kanonische Schreibweise: Base32 ignoriert die unbenutzten Bits im letzten Zeichen,
	// sonst gäbe es vier Schreibweisen desselben Gutscheins und jede würde einzeln eingelöst.
	if err != nil || len(raw) != 22+64 || p.AdminPub == nil || b32.EncodeToString(raw) != enc {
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
	// Länger als maxAdminDays darf keiner gelten: verbrauchte Gutscheine werden nach 5 Monaten vergessen
	if exp > now.Unix()+maxAdminDays*86400 {
		return 0, 0, errVoucher
	}
	return uint32(binary.BigEndian.Uint16(body)), 0, nil
}

func ParseEd25519Pub(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("öffentlicher Gutschein-Schlüssel: 32 Byte base64 erwartet")
	}
	return ed25519.PublicKey(b), nil
}
