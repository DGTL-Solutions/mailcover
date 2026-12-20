package main

import (
	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/ssh"
)

type device struct {
	signer ssh.Signer
	priv   ed25519.PrivateKey
}

func newDevice() device {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return device{s, k}
}

func pullKey() [32]byte {
	var k [32]byte
	copy(k[:], newDevice().priv.Public().(ed25519.PublicKey))
	return k
}
