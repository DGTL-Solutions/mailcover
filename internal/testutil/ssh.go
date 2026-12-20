package testutil

import (
	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/ssh"
)

type Device struct {
	Signer ssh.Signer
	Priv   ed25519.PrivateKey
}

func NewDevice() Device {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return Device{s, k}
}

func PullKey() [32]byte {
	var k [32]byte
	copy(k[:], NewDevice().Priv.Public().(ed25519.PublicKey))
	return k
}
