package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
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

func testAgeKeyPair(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	sp, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return priv, sp.Marshal()
}

// TestAgeEncryptGoldenCiphertext verifies that pre-allocated ageEncryptWithRand
// produces byte-identical ciphertext to origin/main (2d53327) across chunk boundaries.
func TestAgeEncryptGoldenCiphertext(t *testing.T) {
	priv, wire := testAgeKeyPair(t)
	randBytes := make([]byte, 32+ageFileKey+ageStreamNo)
	for i := range randBytes {
		randBytes[i] = byte(0xa0 + i)
	}

	cases := []struct {
		size   int
		ctLen  int
		sha256 string
	}{
		{0, 212, "b7fbcb9b3422af24c7a859349330b0cbdbc6634fd0a97eaf13c56a7c49a13777"},
		{1, 213, "9707517db02ba4f7e24881195f54e34a962041fbd74b53d63817029a34d9e0df"},
		{ageChunk - 1, 65747, "84e81f0a6dd56862105d8c5272731c9f50a7fdeb9228116af6a411bf9f652e72"},
		{ageChunk, 65748, "ed8b8171cb6b18bb9fd92e541ad3d878a06a86c37737d831320856147fcedf8b"},
		{ageChunk + 1, 65765, "45681e2eabc09cbf392a3253ed1223e87a315d9d0554fb798823cb2a4a28a309"},
		{3*ageChunk + 7, 196875, "d2ed77819deb27cc45991f53e97648aab81cfc45936eb7f7f463f652e2415f46"},
	}

	for _, tc := range cases {
		pt := make([]byte, tc.size)
		for i := range pt {
			pt[i] = byte((i*31 + 7) & 0xff)
		}
		ct, err := ageEncryptWithRand(wire, pt, bytes.NewReader(randBytes))
		if err != nil {
			t.Fatalf("size=%d: ageEncryptWithRand: %v", tc.size, err)
		}
		if len(ct) != tc.ctLen {
			t.Fatalf("size=%d: ctLen=%d, want %d", tc.size, len(ct), tc.ctLen)
		}
		sum := sha256.Sum256(ct)
		if got := hex.EncodeToString(sum[:]); got != tc.sha256 {
			t.Fatalf("size=%d: sha256=%s, want %s", tc.size, got, tc.sha256)
		}
		gotPT, err := ageDecrypt(priv, ct)
		if err != nil {
			t.Fatalf("size=%d: ageDecrypt: %v", tc.size, err)
		}
		if !bytes.Equal(gotPT, pt) {
			t.Fatalf("size=%d: decrypted plaintext mismatch", tc.size)
		}
	}
}

// TestAgeDecryptOriginMainVector verifies that the updated ageDecrypt decrypts a
// ciphertext produced directly by unmodified origin/main (2d53327) ageEncrypt.
func TestAgeDecryptOriginMainVector(t *testing.T) {
	priv, _ := testAgeKeyPair(t)
	const originMainCTB64 = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNzaC1lZDI1NTE5IGVWa0NLQSBhM3FvK1NFdG1ydEdOQUM2ZlIwd3NRZ1U3ODNnZXhkSDNrZHI0RmNLTlJRCituZHFGUG5sMHlJYVdxUXNFTW1HSXllalozWVBMZlhJWkdmVFkvTEhPRlkKLS0tIFJSVTkwRTBSUXlaZFIvWDI1UGpSZ2VQNzVnWm5lSy84eFdJK29pWUxqRTgKMRVoqjkfwdVEoJrZT0mAdv2KrXNzCMtx7GgIjSiNNJmrCaOtFbqZ0IAv2DDLyKNYJHrZT2496Gx+y39VIDQADPs9QXn866U0w79Tw65v+nyrfCClfy0Jjg=="
	ct, err := base64.StdEncoding.DecodeString(originMainCTB64)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ageDecrypt(priv, ct)
	if err != nil {
		t.Fatalf("ageDecrypt failed on origin/main vector: %v", err)
	}
	const want = "mailcover origin/main 2d53327 golden ciphertext vector\r\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestAgeDecryptEdgeCases verifies rejection of truncated payloads and trailing empty final chunks.
func TestAgeDecryptEdgeCases(t *testing.T) {
	priv, wire := testAgeKeyPair(t)
	randBytes := make([]byte, 32+ageFileKey+ageStreamNo)
	for i := range randBytes {
		randBytes[i] = byte(0xa0 + i)
	}
	pt := make([]byte, ageChunk)
	for i := range pt {
		pt[i] = byte(i)
	}
	ct, err := ageEncryptWithRand(wire, pt, bytes.NewReader(randBytes))
	if err != nil {
		t.Fatal(err)
	}

	// Header + stream nonce prefix ends right before the first ciphertext chunk.
	ctChunk := ageChunk + chacha20poly1305.Overhead
	prefixLen := len(ct) - ctChunk
	if prefixLen <= 0 {
		t.Fatalf("unexpected prefixLen=%d", prefixLen)
	}

	// Truncated payloads: 0 bytes, 15 bytes, and full chunk + 5 bytes.
	for _, payload := range [][]byte{
		{},
		make([]byte, chacha20poly1305.Overhead-1),
		append(bytes.Clone(ct[prefixLen:]), make([]byte, 5)...),
	} {
		bad := append(bytes.Clone(ct[:prefixLen]), payload...)
		if _, err := ageDecrypt(priv, bad); err != errAge {
			t.Fatalf("payload len %d: got err=%v, want %v", len(payload), err, errAge)
		}
	}

	// Valid non-final full chunk followed by an authenticated empty final chunk (forbidden by age v1).
	fileKey := randBytes[32 : 32+ageFileKey]
	streamNonce := randBytes[32+ageFileKey : 32+ageFileKey+ageStreamNo]
	s, err := chacha20poly1305.New(ageHKDF(fileKey, streamNonce, "payload"))
	if err != nil {
		t.Fatal(err)
	}
	var n [12]byte
	chunk0 := s.Seal(nil, n[:], pt, nil) // i=0, final=0
	binary.BigEndian.PutUint64(n[3:11], 1)
	n[11] = 1
	chunk1 := s.Seal(nil, n[:], nil, nil) // i=1, final=1, empty plaintext
	trailingEmpty := append(bytes.Clone(ct[:prefixLen]), chunk0...)
	trailingEmpty = append(trailingEmpty, chunk1...)
	if _, err := ageDecrypt(priv, trailingEmpty); err != errAge {
		t.Fatalf("trailing empty final chunk: got err=%v, want %v", err, errAge)
	}
}

func benchmarkAgeEncrypt(b *testing.B, size int) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		b.Fatal(err)
	}
	wire := sp.Marshal()
	pt := make([]byte, size)
	for i := range pt {
		pt[i] = byte(i)
	}
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ct, err := ageEncrypt(wire, pt)
		if err != nil {
			b.Fatal(err)
		}
		if len(ct) < size {
			b.Fatalf("short ciphertext: %d", len(ct))
		}
	}
}

func benchmarkAgeDecrypt(b *testing.B, size int) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		b.Fatal(err)
	}
	pt := make([]byte, size)
	for i := range pt {
		pt[i] = byte(i)
	}
	ct, err := ageEncrypt(sp.Marshal(), pt)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		got, err := ageDecrypt(priv, ct)
		if err != nil {
			b.Fatal(err)
		}
		if len(got) != size {
			b.Fatalf("got %d bytes, want %d", len(got), size)
		}
	}
}

func BenchmarkAgeEncrypt10KB(b *testing.B) { benchmarkAgeEncrypt(b, 10<<10) }
func BenchmarkAgeEncrypt1MB(b *testing.B)  { benchmarkAgeEncrypt(b, 1<<20) }
func BenchmarkAgeEncrypt10MB(b *testing.B) { benchmarkAgeEncrypt(b, 10<<20) }
func BenchmarkAgeEncrypt25MB(b *testing.B) { benchmarkAgeEncrypt(b, 25<<20) }

func BenchmarkAgeDecrypt10KB(b *testing.B) { benchmarkAgeDecrypt(b, 10<<10) }
func BenchmarkAgeDecrypt1MB(b *testing.B)  { benchmarkAgeDecrypt(b, 1<<20) }
func BenchmarkAgeDecrypt10MB(b *testing.B) { benchmarkAgeDecrypt(b, 10<<20) }
func BenchmarkAgeDecrypt25MB(b *testing.B) { benchmarkAgeDecrypt(b, 25<<20) }
