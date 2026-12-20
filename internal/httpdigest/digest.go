// Package httpdigest implements the client side of HTTP Digest authentication (RFC 7616, qop=auth).
package httpdigest

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
)

type Challenge struct {
	realm, nonce, opaque, algo string
	h                          func() hash.Hash
}

// Parse picks the best of the challenges: SHA-256 over MD5, no -sess.
func Parse(headers []string) (*Challenge, error) {
	var best *Challenge
	for _, h := range headers {
		scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
		if !strings.EqualFold(scheme, "Digest") {
			continue
		}
		f := Fields(rest)
		qopOK := false
		for q := range strings.SplitSeq(f["qop"], ",") {
			if strings.EqualFold(strings.TrimSpace(q), "auth") {
				qopOK = true
			}
		}
		if !qopOK || f["nonce"] == "" {
			continue
		}
		c := &Challenge{realm: f["realm"], nonce: f["nonce"], opaque: f["opaque"]}
		switch strings.ToUpper(f["algorithm"]) {
		case "SHA-256":
			c.algo, c.h = "SHA-256", sha256.New
		case "MD5", "":
			c.algo, c.h = "MD5", md5.New
		default:
			continue
		}
		if best == nil || (best.algo == "MD5" && c.algo == "SHA-256") {
			best = c
		}
	}
	if best == nil {
		return nil, errors.New("no suitable digest challenge")
	}
	return best, nil
}

// Fields splits k=v, k="v" (with \ escapes inside quotes).
func Fields(s string) map[string]string {
	f := map[string]string{}
	for {
		s = strings.TrimLeft(s, " \t,")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			return f
		}
		k = strings.ToLower(strings.TrimSpace(k))
		rest = strings.TrimLeft(rest, " \t")
		var v strings.Builder
		if strings.HasPrefix(rest, `"`) {
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				v.WriteByte(rest[i])
			}
			s = rest[min(i+1, len(rest)):]
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			v.WriteString(strings.TrimSpace(rest[:end]))
			s = rest[end:]
		}
		f[k] = v.String()
	}
}

func Hex(h func() hash.Hash, parts ...string) string {
	d := h()
	io.WriteString(d, strings.Join(parts, ":"))
	return hex.EncodeToString(d.Sum(nil))
}

func digestQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (c *Challenge) Authorize(user, pass, method, uri string, nc uint32) (string, error) {
	var cn [16]byte
	if _, err := rand.Read(cn[:]); err != nil {
		return "", err
	}
	cnonce := hex.EncodeToString(cn[:])
	ncs := fmt.Sprintf("%08x", nc)
	ha1 := Hex(c.h, user, c.realm, pass)
	ha2 := Hex(c.h, method, uri)
	resp := Hex(c.h, ha1, c.nonce, ncs, cnonce, "auth", ha2)
	s := "Digest username=" + digestQuote(user) +
		", realm=" + digestQuote(c.realm) +
		", nonce=" + digestQuote(c.nonce) +
		", uri=" + digestQuote(uri) +
		", algorithm=" + c.algo +
		", response=" + digestQuote(resp) +
		", qop=auth, nc=" + ncs +
		", cnonce=" + digestQuote(cnonce)
	if c.opaque != "" {
		s += ", opaque=" + digestQuote(c.opaque)
	}
	return s, nil
}
