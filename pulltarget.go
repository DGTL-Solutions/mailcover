package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

const pullPrefix = "pull:"

var errNeedEd25519 = errors.New("pull needs an ed25519 key: ssh-keygen -t ed25519 -f ~/.ssh/mailcover")

func isPull(target string) bool { return strings.HasPrefix(target, pullPrefix) }

// pullBox is the fixed mailbox ID of an account.
func pullBox(acct [32]byte) string { return hex.EncodeToString(kdf(acct[:], "pullbox", 16)) }

func pullTarget(acct [32]byte) string { return pullPrefix + pullBox(acct) }

func boxFromTarget(target string) (string, bool) {
	box := strings.TrimPrefix(target, pullPrefix)
	if b, err := hex.DecodeString(box); !isPull(target) || err != nil || len(b) != 16 {
		return "", false
	}
	return box, true
}

// pullKeyOf extracts the raw Ed25519 key from an SSH key in wire format.
func pullKeyOf(pub []byte) ([32]byte, error) {
	var k [32]byte
	pk, err := ssh.ParsePublicKey(pub)
	if err != nil {
		return k, errNeedEd25519
	}
	ck, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return k, errNeedEd25519
	}
	ed, ok := ck.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return k, errNeedEd25519
	}
	copy(k[:], ed)
	return k, nil
}

// boxDir is the directory name of a mailbox.
func (db *DB) boxDir(box string) string {
	db.mu.RLock()
	m := hmac.New(sha256.New, db.dk)
	db.mu.RUnlock()
	m.Write([]byte("mailcover/v2/box"))
	m.Write([]byte(box))
	return hex.EncodeToString(m.Sum(nil)[:16])
}
