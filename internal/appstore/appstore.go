// Package appstore checks in-app purchases from the iOS app. The app sends the transaction exactly as Apple signed
// it (a JWS from StoreKit 2); this package verifies Apple's signature up to Apple Root CA - G3 and reads what was
// bought. No call to Apple, no account at Apple: the signature is the proof.
//
// What we learn is what the voucher path also learns: that a package was paid. Apple knows who paid, we don't; the
// transaction carries no Apple ID and the app sends no account token.
package appstore

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

//go:embed AppleRootCA-G3.pem
var appleRootPEM []byte

// Apple's markers (Apple PKI): the leaf that signs App Store data and the intermediate that issues it.
var (
	oidLeaf         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	oidIntermediate = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
)

// MaxAge: a purchase must be redeemed within this time. The server frees used-voucher records after about five
// months, so an older transaction could otherwise be redeemed a second time.
const MaxAge = 90 * 24 * time.Hour

var (
	ErrInvalid  = errors.New("not a valid App Store purchase")
	ErrProduct  = errors.New("unknown product")
	ErrRefunded = errors.New("this purchase was refunded")
	ErrSandbox  = errors.New("test purchases are not accepted")
	ErrExpired  = errors.New("this purchase is too old to redeem (90 days)")
)

// Verifier checks transactions for one app.
type Verifier struct {
	BundleID string
	// Products maps product IDs to the credits they give.
	Products map[string]uint32
	// Pull lists the product IDs of a pull year (a non-renewing subscription, section 17).
	Pull map[string]bool
	// Sandbox also accepts TestFlight and Xcode purchases. They cost nothing: only for testing.
	Sandbox bool

	roots *x509.CertPool
}

// New returns a verifier that trusts Apple Root CA - G3.
func New(bundleID string, products map[string]uint32, sandbox bool) *Verifier {
	return &Verifier{BundleID: bundleID, Products: products, Sandbox: sandbox, roots: AppleRoots()}
}

// AppleRoots is the pool with Apple Root CA - G3.
func AppleRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	block, _ := pem.Decode(appleRootPEM)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic("appstore: embedded root: " + err.Error())
	}
	pool.AddCert(c)
	return pool
}

// WithRoots replaces the trusted roots (tests).
func (v *Verifier) WithRoots(p *x509.CertPool) *Verifier {
	v.roots = p
	return v
}

// Purchase is a verified transaction.
type Purchase struct {
	TransactionID string
	ProductID     string
	Credits       uint32
	Pull          bool // one pull year; Credits is 0
	Sandbox       bool
	Purchased     time.Time
}

type header struct {
	Alg string   `json:"alg"`
	X5c []string `json:"x5c"`
}

type transaction struct {
	TransactionID  string `json:"transactionId"`
	BundleID       string `json:"bundleId"`
	ProductID      string `json:"productId"`
	PurchaseDate   int64  `json:"purchaseDate"`
	SignedDate     int64  `json:"signedDate"`
	Quantity       int    `json:"quantity"`
	Type           string `json:"type"`
	Environment    string `json:"environment"`
	RevocationDate int64  `json:"revocationDate"`
}

// Verify checks a signed transaction and returns what it gives.
func (v *Verifier) Verify(jws string, now time.Time) (*Purchase, error) {
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 || len(jws) > 16<<10 {
		return nil, ErrInvalid
	}
	raw := func(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
	hb, err := raw(parts[0])
	if err != nil {
		return nil, ErrInvalid
	}
	var h header
	if json.Unmarshal(hb, &h) != nil || h.Alg != "ES256" || len(h.X5c) < 2 {
		return nil, ErrInvalid
	}
	leaf, err := v.chain(h.X5c, now)
	if err != nil {
		return nil, err
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, ErrInvalid
	}
	sig, err := raw(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, ErrInvalid
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return nil, ErrInvalid
	}

	pb, err := raw(parts[1])
	if err != nil {
		return nil, ErrInvalid
	}
	var t transaction
	if json.Unmarshal(pb, &t) != nil || t.TransactionID == "" {
		return nil, ErrInvalid
	}
	if t.BundleID != v.BundleID {
		return nil, ErrInvalid
	}
	credits, ok := v.Products[t.ProductID]
	pullYear := v.Pull[t.ProductID]
	switch {
	case ok && t.Type == "Consumable":
	case pullYear && !ok && t.Type == "Non-Renewing Subscription":
		if max(t.Quantity, 1) != 1 {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrProduct
	}
	if t.RevocationDate != 0 {
		return nil, ErrRefunded
	}
	sandbox := t.Environment != "Production"
	if sandbox && !v.Sandbox {
		return nil, ErrSandbox
	}
	bought := time.UnixMilli(t.PurchaseDate)
	if t.PurchaseDate == 0 || now.Sub(bought) > MaxAge || bought.After(now.Add(time.Hour)) {
		return nil, ErrExpired
	}
	q := max(t.Quantity, 1)
	if q > 10 {
		return nil, ErrInvalid
	}
	return &Purchase{TransactionID: t.TransactionID, ProductID: t.ProductID, Credits: credits * uint32(q), Pull: pullYear,
		Sandbox: sandbox, Purchased: bought}, nil
}

// chain checks leaf ← intermediate ← root, with Apple's markers on both. The root in x5c is not trusted: only ours.
func (v *Verifier) chain(x5c []string, now time.Time) (*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, s := range x5c {
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, ErrInvalid
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrInvalid
		}
		certs = append(certs, c)
	}
	leaf, inter := certs[0], certs[1]
	if !hasExt(leaf, oidLeaf) || !hasExt(inter, oidIntermediate) {
		return nil, ErrInvalid
	}
	mid := x509.NewCertPool()
	mid.AddCert(inter)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: v.roots, Intermediates: mid, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return leaf, nil
}

func hasExt(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return true
		}
	}
	return false
}
