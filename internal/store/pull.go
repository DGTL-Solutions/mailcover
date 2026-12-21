package store

import (
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
)

const PullPrefix = "pull:"

var ErrNeedEd25519 = errors.New("pull needs an ed25519 key: ssh-keygen -t ed25519 -f ~/.ssh/mailcover")

func IsPull(target string) bool { return strings.HasPrefix(target, PullPrefix) }

// PullBox is the fixed mailbox ID of an account.
func PullBox(acct [32]byte) string { return hex.EncodeToString(kdf(acct[:], "pullbox", 16)) }

func pullTarget(acct [32]byte) string { return PullPrefix + PullBox(acct) }

func BoxFromTarget(target string) (string, bool) {
	box := strings.TrimPrefix(target, PullPrefix)
	if b, err := hex.DecodeString(box); !IsPull(target) || err != nil || len(b) != 16 {
		return "", false
	}
	return box, true
}

// PullKeyOf extracts the raw Ed25519 key from an SSH key in wire format.
func PullKeyOf(pub []byte) ([32]byte, error) {
	var k [32]byte
	pk, err := ssh.ParsePublicKey(pub)
	if err != nil {
		return k, ErrNeedEd25519
	}
	ck, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return k, ErrNeedEd25519
	}
	ed, ok := ck.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return k, ErrNeedEd25519
	}
	copy(k[:], ed)
	return k, nil
}

// BoxDir is the directory name of a mailbox.
func (db *DB) BoxDir(box string) string {
	db.mu.RLock()
	m := hmac.New(sha256.New, db.dk)
	db.mu.RUnlock()
	m.Write([]byte("mailcover/v2/box"))
	m.Write([]byte(box))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// SealPush encrypts a mailbox's push registration for its directory (section 17, notifications): whoever has only the
// pull disk learns neither the device token nor which phone a mailbox belongs to. The directory name is the
// associated data, so a file copied into another mailbox does not open.
func (db *DB) SealPush(dir string, plain []byte) []byte {
	a := db.pushAEAD()
	nonce := make([]byte, a.NonceSize(), a.NonceSize()+len(plain)+a.Overhead())
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plain, []byte(dir))
}

// OpenPush reverses SealPush. False if the file was not sealed for this directory with this database's key.
func (db *DB) OpenPush(dir string, sealed []byte) ([]byte, bool) {
	a := db.pushAEAD()
	if len(sealed) < a.NonceSize()+a.Overhead() {
		return nil, false
	}
	plain, err := a.Open(nil, sealed[:a.NonceSize()], sealed[a.NonceSize():], []byte(dir))
	return plain, err == nil
}

func (db *DB) pushAEAD() cipher.AEAD {
	db.mu.RLock()
	k := kdf(db.dk, "push-token", chacha20poly1305.KeySize)
	db.mu.RUnlock()
	a, _ := chacha20poly1305.NewX(k)
	return a
}
