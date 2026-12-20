package testutil

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// dkimTestKey signs the mails of SignedMail. DKIMLookup publishes it under the selector rsa.
var dkimTestKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// DKIMLookup is a TXT lookup that knows the selector rsa for example.com, other.org and badexample.com.
func DKIMLookup(_ context.Context, name string) ([]string, error) {
	switch name {
	case "rsa._domainkey.example.com", "rsa._domainkey.other.org", "rsa._domainkey.badexample.com":
		der, err := x509.MarshalPKIXPublicKey(&dkimTestKey().PublicKey)
		if err != nil {
			return nil, err
		}
		return []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// SignedMail returns a mail (LF line endings) with a DKIM signature of example.com, selector rsa,
// relaxed/relaxed over from:to:subject:date. The signer is independent of the verifier in dkim.go.
func SignedMail(t testing.TB, from, to, subject string) string {
	t.Helper()
	now := time.Now()
	hdrs := [][2]string{
		{"From", "<" + from + ">"},
		{"To", "<" + to + ">"},
		{"Subject", subject},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", "<x@example.com>"},
	}
	body := "hello\n"
	bh := sha256.Sum256([]byte(relaxedBody(body)))
	val := fmt.Sprintf("v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=rsa;\n\tt=%d; h=from:to:subject:date;\n\tbh=%s;\n\tb=",
		now.Unix(), base64.StdEncoding.EncodeToString(bh[:]))
	var data strings.Builder
	for _, h := range hdrs[:4] {
		data.WriteString(relaxedHeader(h[0], h[1]) + "\r\n")
	}
	data.WriteString(relaxedHeader("DKIM-Signature", val))
	sum := sha256.Sum256([]byte(data.String()))
	sig, err := rsa.SignPKCS1v15(nil, dkimTestKey(), crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b := base64.StdEncoding.EncodeToString(sig)
	var msg strings.Builder
	msg.WriteString("DKIM-Signature: " + val + b[:20] + "\n " + b[20:] + "\n")
	for _, h := range hdrs {
		msg.WriteString(h[0] + ": " + h[1] + "\n")
	}
	msg.WriteString("\n" + body)
	return msg.String()
}

// relaxedHeader canonicalizes one header field (RFC 6376 3.4.2), without the final CRLF.
func relaxedHeader(name, value string) string {
	value = strings.Join(strings.Fields(value), " ")
	return strings.ToLower(name) + ":" + value
}

// relaxedBody canonicalizes a body with LF line endings (RFC 6376 3.4.4).
func relaxedBody(body string) string {
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	var out strings.Builder
	for _, l := range lines {
		out.WriteString(strings.TrimRight(strings.Join(strings.Fields(l), " "), " ") + "\r\n")
	}
	return out.String()
}
