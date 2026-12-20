package store

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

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
