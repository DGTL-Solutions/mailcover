// Package agecrypt encrypts and decrypts age files for ssh-ed25519 recipients.
package agecrypt

// age format (age-encryption.org/v1) with an ssh-ed25519 recipient, as age and rage read it.
// Pull mails are encrypted with it to the account's SSH key: `mailcover sync` can decrypt them,
// but so can any age with `age -d -i ~/.ssh/mailcover`.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
)

const (
	ageIntro    = "age-encryption.org/v1\n"
	ageEdLabel  = "age-encryption.org/v1/ssh-ed25519"
	ageChunk    = 64 * 1024
	ageFileKey  = 16
	ageStreamNo = 16
)

var (
	b64        = base64.RawStdEncoding
	errAge     = errors.New("age: cannot decrypt")
	curveP     = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	errEdPoint = errors.New("age: invalid ed25519 key")
)

// edToX25519 converts the public Ed25519 point to Montgomery form: u = (1+y)/(1-y).
func edToX25519(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errEdPoint
	}
	le := make([]byte, 32)
	copy(le, pub)
	le[31] &= 0x7f
	y := new(big.Int).SetBytes(reverse(le))
	if y.Cmp(curveP) >= 0 {
		return nil, errEdPoint
	}
	one := big.NewInt(1)
	num := new(big.Int).Add(one, y)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, curveP)
	if den.Sign() == 0 {
		return nil, errEdPoint
	}
	u := num.Mul(num, den.ModInverse(den, curveP))
	u.Mod(u, curveP)
	out := make([]byte, 32)
	u.FillBytes(out)
	return reverse(out), nil
}

func reverse(b []byte) []byte {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

func ageHKDF(secret, salt []byte, info string) []byte {
	k, _ := hkdf.Key(sha256.New, secret, salt, info, 32)
	return k
}

func ageTag(sshWire []byte) string {
	h := sha256.Sum256(sshWire)
	return b64.EncodeToString(h[:4])
}

// Encrypt encrypts pt to an ssh-ed25519 key (wire format).
func Encrypt(sshWire, pt []byte) ([]byte, error) {
	return ageEncryptWithRand(sshWire, pt, rand.Reader)
}

func ageEncryptWithRand(sshWire, pt []byte, rng io.Reader) ([]byte, error) {
	pk, err := ssh.ParsePublicKey(sshWire)
	if err != nil {
		return nil, err
	}
	ck, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errEdPoint
	}
	edPub, ok := ck.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return nil, errEdPoint
	}
	their, err := edToX25519(edPub)
	if err != nil {
		return nil, err
	}
	eph := make([]byte, 32)
	if _, err := io.ReadFull(rng, eph); err != nil {
		return nil, err
	}
	ours, _ := curve25519.X25519(eph, curve25519.Basepoint)
	shared, err := curve25519.X25519(eph, their)
	if err != nil {
		return nil, err
	}
	tweak := ageHKDF(nil, sshWire, ageEdLabel)
	if shared, err = curve25519.X25519(tweak, shared); err != nil {
		return nil, err
	}
	wrapKey := ageHKDF(shared, append(append([]byte{}, ours...), their...), ageEdLabel)
	fileKey := make([]byte, ageFileKey)
	if _, err := io.ReadFull(rng, fileKey); err != nil {
		return nil, err
	}
	a, _ := chacha20poly1305.New(wrapKey)
	wrapped := a.Seal(nil, make([]byte, 12), fileKey, nil)

	var h bytes.Buffer
	h.WriteString(ageIntro)
	h.WriteString("-> ssh-ed25519 " + ageTag(sshWire) + " " + b64.EncodeToString(ours) + "\n")
	h.WriteString(b64.EncodeToString(wrapped) + "\n") // 43 characters, one line
	h.WriteString("---")
	mac := hmac.New(sha256.New, ageHKDF(fileKey, nil, "header"))
	mac.Write(h.Bytes())
	h.WriteString(" " + b64.EncodeToString(mac.Sum(nil)) + "\n")

	nonce := make([]byte, ageStreamNo)
	if _, err := io.ReadFull(rng, nonce); err != nil {
		return nil, err
	}
	h.Write(nonce)
	s, _ := chacha20poly1305.New(ageHKDF(fileKey, nonce, "payload"))
	chunks := 1
	if len(pt) > 0 {
		chunks = (len(pt)-1)/ageChunk + 1
	}
	out := make([]byte, h.Len(), h.Len()+len(pt)+chunks*chacha20poly1305.Overhead)
	copy(out, h.Bytes())
	n := make([]byte, 12)
	for i := uint64(0); ; i++ {
		c := pt[:min(len(pt), ageChunk)]
		pt = pt[len(c):]
		binary.BigEndian.PutUint64(n[3:11], i)
		if len(pt) == 0 {
			n[11] = 1
		}
		out = s.Seal(out, n, c, nil)
		if len(pt) == 0 {
			return out, nil
		}
	}
}

// Decrypt decrypts with the private Ed25519 key.
func Decrypt(priv ed25519.PrivateKey, ct []byte) ([]byte, error) {
	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return nil, err
	}
	wire := sshPub.Marshal()
	tag := ageTag(wire)
	h := sha512.Sum512(priv.Seed())
	ourPub, err := edToX25519(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}

	if !bytes.HasPrefix(ct, []byte(ageIntro)) {
		return nil, errAge
	}
	rest := ct[len(ageIntro):]
	line := func() (string, bool) {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			return "", false
		}
		l := string(rest[:i])
		rest = rest[i+1:]
		return l, true
	}
	var fileKey []byte
	l, ok := line()
	for ok && strings.HasPrefix(l, "-> ") {
		args := strings.Split(l[3:], " ")
		// body: lines of 64 characters, the last one shorter
		var body strings.Builder
		for {
			bl, ok2 := line()
			if !ok2 || len(bl) > 64 {
				return nil, errAge
			}
			body.WriteString(bl)
			if len(bl) < 64 {
				break
			}
		}
		if fileKey == nil && len(args) == 3 && args[0] == "ssh-ed25519" && args[1] == tag {
			fileKey = unwrapEd(h[:32], ourPub, wire, args[2], body.String())
		}
		l, ok = line()
	}
	if !ok || !strings.HasPrefix(l, "--- ") || fileKey == nil {
		return nil, errAge
	}
	got, err := b64.DecodeString(l[4:])
	if err != nil {
		return nil, errAge
	}
	headerLen := len(ct) - len(rest) - len(l) - 1 + 3
	mac := hmac.New(sha256.New, ageHKDF(fileKey, nil, "header"))
	mac.Write(ct[:headerLen])
	if !hmac.Equal(mac.Sum(nil), got) {
		return nil, errAge
	}
	if len(rest) < ageStreamNo {
		return nil, errAge
	}
	s, _ := chacha20poly1305.New(ageHKDF(fileKey, rest[:ageStreamNo], "payload"))
	rest = rest[ageStreamNo:]
	const ctChunk = ageChunk + chacha20poly1305.Overhead
	if len(rest) < chacha20poly1305.Overhead {
		return nil, errAge
	}
	if rem := len(rest) % ctChunk; rem > 0 && rem < chacha20poly1305.Overhead {
		return nil, errAge
	}
	chunks := (len(rest)-1)/ctChunk + 1
	out := make([]byte, 0, len(rest)-chunks*chacha20poly1305.Overhead)
	n := make([]byte, 12)
	for i := uint64(0); ; i++ {
		c := rest[:min(len(rest), ctChunk)]
		rest = rest[len(c):]
		binary.BigEndian.PutUint64(n[3:11], i)
		n[11] = 0
		if len(rest) == 0 {
			n[11] = 1
		}
		prevLen := len(out)
		var err error
		out, err = s.Open(out, n, c, nil)
		if err != nil {
			return nil, errAge
		}
		if n[11] == 1 {
			if len(out) == prevLen && i > 0 {
				return nil, errAge
			}
			return out, nil
		}
	}
}

func unwrapEd(scalar, ourPub, wire []byte, ephB64, body string) []byte {
	eph, err := b64.DecodeString(ephB64)
	if err != nil || len(eph) != 32 {
		return nil
	}
	wrapped, err := b64.DecodeString(body)
	if err != nil || len(wrapped) != ageFileKey+16 {
		return nil
	}
	shared, err := curve25519.X25519(scalar, eph)
	if err != nil {
		return nil
	}
	if shared, err = curve25519.X25519(ageHKDF(nil, wire, ageEdLabel), shared); err != nil {
		return nil
	}
	a, _ := chacha20poly1305.New(ageHKDF(shared, append(append([]byte{}, eph...), ourPub...), ageEdLabel))
	k, err := a.Open(nil, make([]byte, 12), wrapped, nil)
	if err != nil {
		return nil
	}
	return k
}
