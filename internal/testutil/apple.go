package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

var (
	appleOIDLeaf         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	appleOIDIntermediate = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
)

// ApplePKI stands in for Apple's App Store signing: root, intermediate and leaf, with Apple's markers when asked.
type ApplePKI struct {
	Roots     *x509.CertPool // trusts this chain
	OtherRoot *x509.CertPool // trusts an unrelated root
	leafKey   *ecdsa.PrivateKey
	x5c       []string
}

func appleCert(t *testing.T, tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func NewApplePKI(t *testing.T, leafExt, interExt bool) *ApplePKI {
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	rk, ik, lk := key(), key(), key()
	start, end := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: start, NotAfter: end,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rc := appleCert(t, root, root, &rk.PublicKey, rk)
	inter := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "inter"}, NotBefore: start, NotAfter: end,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if interExt {
		inter.ExtraExtensions = []pkix.Extension{{Id: appleOIDIntermediate, Value: []byte{5, 0}}}
	}
	ic := appleCert(t, inter, rc, &ik.PublicKey, rk)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: start, NotAfter: end,
		KeyUsage: x509.KeyUsageDigitalSignature}
	if leafExt {
		leaf.ExtraExtensions = []pkix.Extension{{Id: appleOIDLeaf, Value: []byte{5, 0}}}
	}
	lc := appleCert(t, leaf, ic, &lk.PublicKey, ik)
	p := &ApplePKI{Roots: x509.NewCertPool(), leafKey: lk, OtherRoot: x509.NewCertPool()}
	p.Roots.AddCert(rc)
	other := appleCert(t, root, root, &ik.PublicKey, ik)
	p.OtherRoot.AddCert(other)
	for _, c := range []*x509.Certificate{lc, ic, rc} {
		p.x5c = append(p.x5c, base64.StdEncoding.EncodeToString(c.Raw))
	}
	return p
}

// Sign returns the transaction as a JWS, the way StoreKit 2 hands it over.
func (p *ApplePKI) Sign(t *testing.T, tx map[string]any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	input := enc(map[string]any{"alg": "ES256", "x5c": p.x5c}) + "." + enc(tx)
	d := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, p.leafKey, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
