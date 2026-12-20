package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAgeRoundtrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for _, n := range []int{0, 1, ageChunk - 1, ageChunk, ageChunk + 1, 3*ageChunk + 7} {
		pt := make([]byte, n)
		rand.Read(pt)
		ct, err := ageEncrypt(sp.Marshal(), pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ageDecrypt(priv, ct)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: %v", n, err)
		}
		if _, err := ageDecrypt(other, ct); err == nil {
			t.Fatal("fremder Schlüssel entschlüsselt")
		}
		for _, cut := range []int{1, 17, len(ct) / 2} {
			if cut < len(ct) {
				if _, err := ageDecrypt(priv, ct[:len(ct)-cut]); err == nil {
					t.Fatalf("n=%d gekürzt um %d angenommen", n, cut)
				}
			}
		}
		bad := bytes.Clone(ct)
		bad[len(bad)-1] ^= 1
		if _, err := ageDecrypt(priv, bad); err == nil {
			t.Fatal("verändert angenommen")
		}
	}
}

// Austausch mit dem echten age: AGE_INTEROP=<dir> schreibt Schlüssel und Datei,
// liest von dort eine mit age verschlüsselte zurück (siehe Test-Anleitung im Plan).
func TestAgeInterop(t *testing.T) {
	dir := os.Getenv("AGE_INTEROP")
	if dir == "" {
		t.Skip("AGE_INTEROP nicht gesetzt")
	}
	keyFile := filepath.Join(dir, "id")
	b, err := os.ReadFile(keyFile)
	if os.IsNotExist(err) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		blk, _ := ssh.MarshalPrivateKey(priv, "")
		b = pem.EncodeToMemory(blk)
		os.WriteFile(keyFile, b, 0o600)
		sp, _ := ssh.NewPublicKey(priv.Public())
		os.WriteFile(keyFile+".pub", ssh.MarshalAuthorizedKey(sp), 0o644)
		ct, _ := ageEncrypt(sp.Marshal(), []byte("from mailcover\n"))
		os.WriteFile(filepath.Join(dir, "from-mc.age"), ct, 0o644)
		return
	}
	k, err := ssh.ParseRawPrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := os.ReadFile(filepath.Join(dir, "from-age.age"))
	pt, err := ageDecrypt(*k.(*ed25519.PrivateKey), ct)
	if err != nil || string(pt) != "from age\n" {
		t.Fatalf("%q %v", pt, err)
	}
}
