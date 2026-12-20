package store

// API tokens let a password manager create aliases over HTTPS (docs/design.md, section 18).
//
//	Token  = "mct1_" ‖ base64url(secret(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(HKDF(dk), address, AD = record id))
//	Record = an ordinary key record (section 5.3), derived from the secret instead of an SSH key
//
// A token is a device of its account: it takes a device slot, shows up in keys and goes with revoke.
// The account marks which labels are tokens. The disk holds nothing that tells a token record from a key
// record. The token carries its target address, sealed with a key from dk: who holds only the token can
// create aliases to that address, but cannot read it. The address must still be confirmed in the account
// whenever an alias is created, so forget also stops the tokens for it.

import (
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
	// MaxTokenLen bounds what is worth parsing: prefix plus base64 of secret, nonce, longest address and tag.
	MaxTokenLen = len(tokenPrefix) + (tokenSecret+nonceLen+254+tagLen+2)/3*4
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
func (db *DB) NewToken(acct [32]byte, addr string) (string, error) {
	h := addrHash(acct, addr)
	secret := make([]byte, tokenSecret)
	rand.Read(secret)
	pub := tokenPub(secret)
	err := db.tx(func(t *txn) error {
		a, ok := db.account(acct)
		if !ok {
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
	b := make([]byte, 0, tokenSecret+nonceLen+len(addr)+tagLen)
	b = append(b, secret...)
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	b = append(b, nonce...)
	b = aead.Seal(b, nonce, []byte(addr), id)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// TokenAccount opens a token: its account and target address. Every failure is ErrBadToken.
// Whether the address is still confirmed is checked by NewForAccount.
func (db *DB) TokenAccount(token string) (acct [32]byte, addr string, err error) {
	if len(token) > MaxTokenLen || !strings.HasPrefix(token, tokenPrefix) {
		return acct, "", ErrBadToken
	}
	b, err := base64.RawURLEncoding.DecodeString(token[len(tokenPrefix):])
	if err != nil || len(b) < tokenSecret+nonceLen+tagLen+3 {
		return acct, "", ErrBadToken
	}
	secret, nonce, ct := b[:tokenSecret], b[tokenSecret:tokenSecret+nonceLen], b[tokenSecret+nonceLen:]
	pub := tokenPub(secret)
	db.mu.RLock()
	acct, label, ok := db.keyRec(pub)
	var a *Account
	if ok {
		a, ok = db.account(acct)
	}
	db.mu.RUnlock()
	if !ok {
		return [32]byte{}, "", ErrBadToken
	}
	n := 0
	for i, l := range a.Labels {
		if l == label && l != ([4]byte{}) {
			n = i + 1
		}
	}
	if !a.IsToken(n) {
		return [32]byte{}, "", ErrBadToken
	}
	aead, err := db.tokenAEAD()
	if err != nil {
		return [32]byte{}, "", ErrBadToken
	}
	id, _ := deriveKey(pub)
	pt, err := aead.Open(nil, nonce, ct, id)
	if err != nil {
		return [32]byte{}, "", ErrBadToken
	}
	return acct, string(pt), nil
}
