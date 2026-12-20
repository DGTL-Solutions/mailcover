package store

// API tokens let a password manager create aliases over HTTPS (docs/design.md, section 18).
//
//	Token  = "mct1_" ‖ base64url(secret(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(HKDF(dk), length(1) ‖ address ‖ zeros up to 255, AD = record id))
//	Record = an ordinary key record (section 5.3), derived from the secret instead of an SSH key
//
// A token is a device of its account: it takes a device slot, shows up in keys and goes with revoke.
// The account marks which labels are tokens. The disk holds nothing that tells a token record from a key
// record. The token carries its target address, sealed with a key from dk and padded, so every token has the
// same length: who holds only the token can create aliases to that address, but cannot read it, not even its
// length. The address must still be confirmed in the account whenever an alias is created, so forget stops the
// tokens for it (until the address is confirmed again).

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	tokenPrefix = "mct1_"
	tokenSecret = 32
	tokenAlg    = "mailcover-api-token" // never an SSH key type, so no SSH key derives the same record
	tokenPad    = 255                   // length byte and the longest address (254)
	// TokenLen is the length of every token: prefix plus base64 of secret, nonce, padded address and tag.
	TokenLen = len(tokenPrefix) + ((tokenSecret+nonceLen+tokenPad+tagLen)*4+2)/3
)

// ErrBadToken is the one answer for every token that does not work: unknown, revoked, malformed.
var ErrBadToken = errors.New("invalid API token")

// tokenPub is the stand-in for the public key: SSH wire format with a type no SSH key has.
func tokenPub(secret []byte) []byte {
	p := binary.BigEndian.AppendUint32(nil, uint32(len(tokenAlg)))
	p = append(p, tokenAlg...)
	return append(p, secret...)
}

func (db *DB) tokenAEAD() (interface {
	Seal(dst, nonce, plaintext, ad []byte) []byte
	Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
}, error) {
	return chacha20poly1305.NewX(kdf(db.dk, "token-address", 32))
}

// IsToken reports whether the n-th device (starting at 1) is an API token.
func (a *Account) IsToken(n int) bool {
	return n >= 1 && n <= MaxDev && a.Labels[n-1] != ([4]byte{}) && a.TokenSlot&(1<<(n-1)) != 0
}

// NewToken creates an API token for a confirmed address of the account. It is shown once and never stored.
func (db *DB) NewToken(acct [32]byte, issuer [4]byte, addr string) (string, error) {
	h := addrHash(acct, addr)
	secret := make([]byte, tokenSecret)
	rand.Read(secret)
	pub := tokenPub(secret)
	err := db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		// The SSH device may have been revoked while the address was hashed.
		if !ok || !a.hasLabel(issuer) || a.isTokenLabel(issuer) {
			return ErrNoAccount
		}
		if a.hashIndex(h) < 0 {
			return ErrNotVerified
		}
		n, err := t.addDevice(a, pub)
		if err != nil {
			return err
		}
		a.TokenSlot |= 1 << n
		return t.putAccount(a)
	})
	if err != nil {
		return "", err
	}
	aead, err := db.tokenAEAD()
	if err != nil {
		return "", err
	}
	id, _ := deriveKey(pub)
	pt := make([]byte, tokenPad)
	pt[0] = byte(len(addr))
	copy(pt[1:], addr)
	b := make([]byte, 0, tokenSecret+nonceLen+tokenPad+tagLen)
	b = append(b, secret...)
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	b = append(b, nonce...)
	b = aead.Seal(b, nonce, pt, id)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// TokenAccount opens a token: its account and target address. Every failure is ErrBadToken.
// Whether the address is still confirmed is checked when an alias is made.
func (db *DB) TokenAccount(token string) (acct [32]byte, addr string, err error) {
	acct, addr, _, err = db.openToken(token)
	return acct, addr, err
}

func (db *DB) openToken(token string) (acct [32]byte, addr string, pub []byte, err error) {
	if len(token) != TokenLen || !strings.HasPrefix(token, tokenPrefix) {
		return acct, "", nil, ErrBadToken
	}
	b, err := base64.RawURLEncoding.DecodeString(token[len(tokenPrefix):])
	if err != nil || len(b) != tokenSecret+nonceLen+tokenPad+tagLen {
		return acct, "", nil, ErrBadToken
	}
	secret, nonce, ct := b[:tokenSecret], b[tokenSecret:tokenSecret+nonceLen], b[tokenSecret+nonceLen:]
	pub = tokenPub(secret)
	db.mu.RLock()
	acct, ok := db.tokenRec(pub)
	db.mu.RUnlock()
	if !ok {
		return [32]byte{}, "", nil, ErrBadToken
	}
	aead, err := db.tokenAEAD()
	if err != nil {
		return [32]byte{}, "", nil, ErrBadToken
	}
	id, _ := deriveKey(pub)
	pt, err := aead.Open(nil, nonce, ct, id)
	if err != nil || int(pt[0]) > tokenPad-1 {
		return [32]byte{}, "", nil, ErrBadToken
	}
	return acct, string(pt[1 : 1+int(pt[0])]), pub, nil
}

// tokenRec: the account of a token record, if its label is still a token of that account. Under db.mu.
func (db *DB) tokenRec(pub []byte) ([32]byte, bool) {
	acct, label, ok := db.keyRec(pub)
	if !ok {
		return acct, false
	}
	a, ok := db.account(acct)
	if !ok {
		return acct, false
	}
	for i, l := range a.Labels {
		if l == label && l != ([4]byte{}) {
			return acct, a.IsToken(i + 1)
		}
	}
	return acct, false
}

// NewForToken makes an alias to the token's address. The token is checked again inside the transaction, so a
// revoke that lands while Argon2id runs still stops it. If ctx is done after Argon2id (the client gave up), no
// alias is made and no credit spent.
func (db *DB) NewForToken(ctx context.Context, token string) (string, [32]byte, error) {
	acct, addr, pub, err := db.openToken(token)
	if err != nil {
		return "", acct, err
	}
	h := addrHash(acct, addr)
	if err := ctx.Err(); err != nil {
		return "", acct, err
	}
	var alias string
	err = db.tx(func(t *txn) error {
		// Acquiring the database and file locks can block after the first check.
		if err := ctx.Err(); err != nil {
			return err
		}
		if now, ok := db.tokenRec(pub); !ok || now != acct {
			return ErrBadToken
		}
		var err error
		alias, err = t.newAlias(acct, h, addr)
		return err
	})
	return alias, acct, err
}
