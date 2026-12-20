//go:debug rsa1024min=0

package main

// rsa1024min=0 nur im Test: So kann ein 512-Bit-Schlüssel signieren, und es greift unsere eigene Grenze.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testToken   = "v-abc123@mailcover.de"
	testSubject = "mailcover bestaetigen"
)

var (
	testNow    = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	testRSAKey = sync.OnceValue(func() *rsa.PrivateKey { return genRSA(2048) })
	testRSA512 = sync.OnceValue(func() *rsa.PrivateKey { return genRSA(512) })
	testEdKey  = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
)

func genRSA(bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return k
}

type fakeDNS map[string][]string

func (f fakeDNS) lookup(_ context.Context, name string) ([]string, error) {
	r, ok := f[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return r, nil
}

func rsaRecord(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

func edRecord(pub ed25519.PublicKey) string {
	return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)
}

// testDNS kennt die Selektoren rsa und ed für einige Domains.
func testDNS() fakeDNS {
	f := fakeDNS{}
	for _, d := range []string{"example.com", "other.org", "badexample.com"} {
		f["rsa._domainkey."+d] = []string{rsaRecord(&testRSAKey().PublicKey)}
		f["ed._domainkey."+d] = []string{edRecord(testEdKey.Public().(ed25519.PublicKey))}
	}
	f["pkcs1._domainkey.example.com"] = []string{"k=rsa; p=" + base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&testRSAKey().PublicKey))}
	f["revoked._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}
	f["small._domainkey.example.com"] = []string{rsaRecord(&testRSA512().PublicKey)}
	f["testing._domainkey.example.com"] = []string{rsaRecord(&testRSAKey().PublicKey) + "; t=y"}
	f["strict._domainkey.example.com"] = []string{rsaRecord(&testRSAKey().PublicKey) + "; t=s"}
	f["sha1._domainkey.example.com"] = []string{rsaRecord(&testRSAKey().PublicKey) + "; h=sha1"}
	return f
}

// tsig beschreibt eine Testsignatur.
type tsig struct {
	key   crypto.Signer // *rsa.PrivateKey oder ed25519.PrivateKey
	d, s  string
	canon string // leer = relaxed/relaxed
	h     string // leer = from:to:subject:date
	t     int64  // 0 = testNow, -1 = kein t=
	extra string // weitere Tags, z. B. "l=5; "
}

// signMail setzt eine echte DKIM-Signature oben auf die Mail (LF-Zeilenenden).
func signMail(t testing.TB, msg string, o tsig) string {
	t.Helper()
	if o.canon == "" {
		o.canon = "relaxed/relaxed"
	}
	if o.h == "" {
		o.h = "from:to:subject:date"
	}
	if o.d == "" {
		o.d = "example.com"
	}
	hc, bc, _ := strings.Cut(o.canon, "/")
	m, err := dkimParse([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	bh := sha256.Sum256(dkimBody(m.body, bc == "relaxed"))
	a := "ed25519-sha256"
	if _, ok := o.key.(*rsa.PrivateKey); ok {
		a = "rsa-sha256"
	}
	ts := ""
	switch o.t {
	case 0:
		ts = fmt.Sprintf("t=%d; ", testNow.Unix())
	case -1:
	default:
		ts = fmt.Sprintf("t=%d; ", o.t)
	}
	val := fmt.Sprintf("v=1; a=%s; c=%s; d=%s; s=%s;\n\t%s%sh=%s;\n\tbh=%s;\n\tb=",
		a, o.canon, o.d, o.s, ts, o.extra, o.h, base64.StdEncoding.EncodeToString(bh[:]))
	m2, err := dkimParse([]byte("DKIM-Signature: " + val + "\n" + msg))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range strings.Split(o.h, ":") {
		names = append(names, strings.ToLower(strings.TrimSpace(n)))
	}
	sum := sha256.Sum256(dkimHeaderData(m2, 0, names, hc == "relaxed"))
	var sig []byte
	switch k := o.key.(type) {
	case *rsa.PrivateKey:
		if sig, err = rsa.SignPKCS1v15(nil, k, crypto.SHA256, sum[:]); err != nil {
			t.Fatal(err)
		}
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, sum[:])
	}
	b := base64.StdEncoding.EncodeToString(sig)
	return "DKIM-Signature: " + val + b[:20] + "\n " + b[20:] + "\n" + msg
}

func rsaSig() tsig { return tsig{key: testRSAKey(), s: "rsa"} }
func edSig() tsig  { return tsig{key: testEdKey, s: "ed"} }

// baseMail ist eine gültige Bestätigungsmail, extra kommt zu den Kopfzeilen.
func baseMail(extra string) string {
	return "From: Alice Example <Alice@Example.com>\n" +
		"To: Mailcover <" + strings.ToUpper(testToken) + ">\n" +
		"Subject:  Mailcover Bestaetigen \n" +
		"Date: " + testNow.Add(-time.Minute).Format(time.RFC1123Z) + "\n" +
		"Message-ID: <1@example.com>\n" +
		extra +
		"\n" +
		"Hallo  Welt \t\n\nzweite Zeile\n\n\n"
}

func check(dns fakeDNS, msg string) (string, error) {
	return checkSignedMail(context.Background(), []byte(msg), testToken, testSubject, testNow, dns.lookup)
}

func TestCheckSignedMailValid(t *testing.T) {
	dns := testDNS()
	cases := []struct {
		name string
		msg  string
	}{
		{"rsa relaxed", signMail(t, baseMail(""), rsaSig())},
		{"rsa simple", signMail(t, baseMail(""), tsig{key: testRSAKey(), s: "rsa", canon: "simple/simple"})},
		{"ed25519 relaxed", signMail(t, baseMail(""), edSig())},
		{"ed25519 simple", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", canon: "simple/simple"})},
		{"gemischt", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", canon: "relaxed/simple"})},
		{"nur header-kanonisierung", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", canon: "relaxed"})},
		{"pkcs1-schlüssel", signMail(t, baseMail(""), tsig{key: testRSAKey(), s: "pkcs1"})},
		{"ohne t, date signiert", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", t: -1})},
		{"x in der zukunft", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", extra: fmt.Sprintf("x=%d; ", testNow.Unix()+60)})},
		{"i in subdomain", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", extra: "i=alice@mail.example.com; "})},
		{"t=s mit i gleich d", signMail(t, baseMail(""), tsig{key: testRSAKey(), s: "strict", extra: "i=@example.com; "})},
		{"h mit fehlender instanz", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", h: "from:to:subject:date:from:subject:reply-to"})},
		{"auto-submitted no", signMail(t, baseMail("Auto-Submitted: no\n"), edSig())},
		{"zweite gültige signatur reicht", signMail(t, signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", d: "other.org"}), edSig())},
		{"leerer body", signMail(t, strings.SplitAfter(baseMail(""), "\n\n")[0], rsaSig())},
		{"ohne leerzeile", signMail(t, strings.TrimSuffix(strings.SplitAfter(baseMail(""), "\n\n")[0], "\n"), edSig())},
		{"gefaltete kopfzeilen", signMail(t, strings.Replace(baseMail(""), "To: Mailcover", "To:\n\tMailcover", 1), tsig{key: testEdKey, s: "ed", canon: "simple/simple"})},
		{"5 signaturen", nSigs(t, 5)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			from, err := check(dns, c.msg)
			if err != nil {
				t.Fatal(err)
			}
			if from != "alice@example.com" {
				t.Fatalf("from = %q", from)
			}
		})
	}

	t.Run("übergeordnete domain", func(t *testing.T) {
		msg := signMail(t, strings.Replace(baseMail(""), "Alice@Example.com", "bob@Mail.Example.com", 1), edSig())
		if from, err := check(dns, msg); err != nil || from != "bob@mail.example.com" {
			t.Fatalf("from = %q, err = %v", from, err)
		}
	})
	t.Run("crlf statt lf", func(t *testing.T) {
		msg := strings.ReplaceAll(signMail(t, baseMail(""), rsaSig()), "\n", "\r\n")
		if _, err := check(dns, msg); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("relaxed übersteht umformatierung", func(t *testing.T) {
		msg := signMail(t, baseMail(""), edSig())
		msg = strings.Replace(msg, "Hallo  Welt", "Hallo \t Welt", 1)
		msg = strings.Replace(msg, "Subject:  Mailcover", "SUBJECT:Mailcover", 1)
		if _, err := check(dns, msg); err != nil {
			t.Fatal(err)
		}
	})
}

func nSigs(t *testing.T, n int) string {
	msg := baseMail("")
	for range n {
		msg = signMail(t, msg, edSig())
	}
	return msg
}

func TestCheckSignedMailRejects(t *testing.T) {
	dns := testDNS()
	old := testNow.Add(-2 * time.Hour)
	cases := []struct {
		name string
		msg  string
	}{
		{"falscher betreff", signMail(t, strings.Replace(baseMail(""), "Mailcover Bestaetigen", "Hallo", 1), edSig())},
		{"antwort-betreff", signMail(t, strings.Replace(baseMail(""), "Mailcover Bestaetigen", "Re: mailcover bestaetigen", 1), edSig())},
		{"kodierter betreff", signMail(t, strings.Replace(baseMail(""), "Mailcover Bestaetigen", "=?utf-8?q?mailcover_bestaetigen?=", 1), edSig())},
		{"unicode-faltung im betreff", signMail(t, strings.Replace(baseMail(""), "Mailcover Bestaetigen", "mailcover bestaetigenK", 1), edSig())},
		{"zweites from signiert", signMail(t, baseMail("From: bob@example.com\n"), edSig())},
		{"zweites from unsigniert", "From: mallory@evil.example\n" + signMail(t, baseMail(""), edSig())},
		{"zweites to", "To: " + testToken + "\n" + signMail(t, strings.Replace(baseMail(""), strings.ToUpper(testToken), "x@mailcover.de", 1), edSig())},
		{"zweiter betreff", signMail(t, baseMail("Subject: mailcover bestaetigen\n"), edSig())},
		{"date fehlt", signMail(t, removeLine(baseMail(""), "Date:"), tsig{key: testEdKey, s: "ed", h: "from:to:subject"})},
		{"to fehlt", signMail(t, removeLine(baseMail(""), "To:"), edSig())},
		{"to ohne token", signMail(t, strings.Replace(baseMail(""), strings.ToUpper(testToken), "v-other@mailcover.de", 1), edSig())},
		{"token nur im namen", signMail(t, strings.Replace(baseMail(""), "To: Mailcover <"+strings.ToUpper(testToken)+">", `To: "`+testToken+`" <x@mailcover.de>`, 1), edSig())},
		{"fremde domain", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", d: "other.org"})},
		{"d=badexample.com bei example.com", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", d: "badexample.com"})},
		{"d=example.com bei badexample.com", signMail(t, strings.Replace(baseMail(""), "Alice@Example.com", "alice@badexample.com", 1), edSig())},
		{"l= gesetzt", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", extra: "l=10; "})},
		{"subject nicht signiert", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", h: "from:to:date"})},
		{"from nicht signiert", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", h: "subject:to:date"})},
		{"x abgelaufen", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", extra: fmt.Sprintf("x=%d; ", testNow.Unix()-10)})},
		{"x vor t", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", t: testNow.Unix() + 120, extra: fmt.Sprintf("x=%d; ", testNow.Unix()+60)})},
		{"t älter als 1h", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", t: old.Unix()})},
		{"t in der zukunft", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", t: testNow.Add(10 * time.Minute).Unix()})},
		{"ohne t, date nicht signiert", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", t: -1, h: "from:to:subject"})},
		{"ohne t, date alt", signMail(t, strings.Replace(baseMail(""), testNow.Add(-time.Minute).Format(time.RFC1123Z), old.Format(time.RFC1123Z), 1), tsig{key: testEdKey, s: "ed", t: -1})},
		{"auto-submitted", signMail(t, baseMail("Auto-Submitted: auto-replied\n"), edSig())},
		{"auto-submitted unsigniert", "Auto-Submitted: auto-generated\n" + signMail(t, baseMail(""), edSig())},
		{"precedence bulk", signMail(t, baseMail("Precedence: Bulk\n"), edSig())},
		{"list-id", signMail(t, baseMail("List-Id: <x.example.com>\n"), edSig())},
		{"in-reply-to", signMail(t, baseMail("In-Reply-To: <0@example.com>\n"), edSig())},
		{"references", signMail(t, baseMail("References: <0@example.com>\n"), edSig())},
		{"body geändert", strings.Replace(signMail(t, baseMail(""), edSig()), "zweite Zeile", "zweite Zeile!", 1)},
		{"body angehängt", signMail(t, baseMail(""), rsaSig()) + "mehr\n"},
		{"header geändert", strings.Replace(signMail(t, baseMail(""), edSig()), "Mailcover Bestaetigen", "MAILCOVER BESTAETIGEN", 1)},
		{"simple: leerraum geändert", strings.Replace(signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", canon: "simple/simple"}), "Hallo  Welt", "Hallo Welt", 1)},
		{"schlüssel widerrufen", signMail(t, baseMail(""), tsig{key: testRSAKey(), s: "revoked"})},
		{"rsa 512 bit", signMail(t, baseMail(""), tsig{key: testRSA512(), s: "small"})},
		{"schlüssel im testmodus", signMail(t, baseMail(""), tsig{key: testRSAKey(), s: "testing"})},
		{"t=s mit i in subdomain", signMail(t, baseMail(""), tsig{key: testRSAKey(), s: "strict", extra: "i=@mail.example.com; "})},
		{"i außerhalb von d", signMail(t, baseMail(""), tsig{key: testEdKey, s: "ed", extra: "i=@evil.example; "})},
		{"schlüssel nur sha1", signMail(t, baseMail(""), tsig{key: testRSAKey(), s: "sha1"})},
		{"falscher schlüsseltyp", signMail(t, baseMail(""), tsig{key: testEdKey, s: "rsa"})},
		{"unbekannter selektor", signMail(t, baseMail(""), tsig{key: testEdKey, s: "nope"})},
		{"6 signaturen", nSigs(t, 6)},
		{"keine signatur", baseMail("")},
		{"from nicht ascii", signMail(t, strings.Replace(baseMail(""), "Alice@Example.com", "jürgen@example.com", 1), edSig())},
		{"from name nicht ascii", signMail(t, strings.Replace(baseMail(""), "Alice Example", "Jürgen", 1), edSig())},
		{"gequoteter lokaler teil", signMail(t, strings.Replace(baseMail(""), "Alice@Example.com", `"alice"@example.com`, 1), edSig())},
		{"gequoteter lokaler teil mit at", signMail(t, strings.Replace(baseMail(""), "Alice@Example.com", `"victim@gmail.com"@example.com`, 1), edSig())},
		{"from gruppe", signMail(t, strings.Replace(baseMail(""), "From: Alice Example <Alice@Example.com>", "From: Freunde: alice@example.com;", 1), edSig())},
		{"from zwei adressen", signMail(t, strings.Replace(baseMail(""), "Alice@Example.com>", "Alice@Example.com>, bob@example.com", 1), edSig())},
		{"from mit route", signMail(t, strings.Replace(baseMail(""), "<Alice@Example.com>", "<@evil.example:alice@example.com>", 1), edSig())},
		{"nacktes cr", strings.Replace(signMail(t, baseMail(""), edSig()), "Hallo", "Ha\rllo", 1)},
		{"faltung am anfang", " x\n" + signMail(t, baseMail(""), edSig())},
		{"kopfzeile ohne doppelpunkt", strings.Replace(signMail(t, baseMail(""), edSig()), "Message-ID:", "Message-ID", 1)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if from, err := check(dns, c.msg); err == nil {
				t.Fatalf("angenommen: %q", from)
			} else {
				t.Log(err)
			}
		})
	}
}

func removeLine(msg, prefix string) string {
	var out []string
	for _, l := range strings.SplitAfter(msg, "\n") {
		if !strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}

func TestCheckSignedMailDNSContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var got context.Context
	look := func(c context.Context, name string) ([]string, error) {
		got = c
		return nil, c.Err()
	}
	msg := signMail(t, baseMail(""), edSig())
	if _, err := checkSignedMail(ctx, []byte(msg), testToken, testSubject, testNow, look); err == nil {
		t.Fatal("angenommen trotz dns-fehler")
	}
	if got != ctx {
		t.Fatal("ctx nicht an die dns-abfrage weitergegeben")
	}
}

// RFC 6376 3.4.5: das Beispiel für beide Kanonisierungen.
func TestDKIMCanonRFC6376(t *testing.T) {
	m, err := dkimParse([]byte("A: X\r\nB : Y\t\r\n\tZ  \r\n\r\n C \r\nD \t E\r\n\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	var rh, sh string
	for _, f := range m.fields {
		rh += dkimCanonHeader(f.raw, true)
		sh += dkimCanonHeader(f.raw, false)
	}
	if rh != "a:X\r\nb:Y Z\r\n" {
		t.Errorf("relaxed header = %q", rh)
	}
	if sh != "A: X\r\nB : Y\t\r\n\tZ  \r\n" {
		t.Errorf("simple header = %q", sh)
	}
	if b := string(dkimBody(m.body, true)); b != " C\r\nD E\r\n" {
		t.Errorf("relaxed body = %q", b)
	}
	if b := string(dkimBody(m.body, false)); b != " C \r\nD \t E\r\n" {
		t.Errorf("simple body = %q", b)
	}
}

func TestDKIMBodyEdgeCases(t *testing.T) {
	cases := []struct{ in, simple, relaxed string }{
		{"", "\r\n", ""},
		{"\r\n", "\r\n", ""},
		{"\r\n\r\n", "\r\n", ""},
		{" \t \r\n\r\n", " \t \r\n", ""},
		{"a", "a\r\n", "a\r\n"},
		{"a\r\n \r\n\t\r\n", "a\r\n \r\n\t\r\n", "a\r\n"},
		{"a \r\n\r\nb\r\n", "a \r\n\r\nb\r\n", "a\r\n\r\nb\r\n"},
	}
	for _, c := range cases {
		if got := string(dkimBody([]byte(c.in), false)); got != c.simple {
			t.Errorf("simple(%q) = %q, erwartet %q", c.in, got, c.simple)
		}
		if got := string(dkimBody([]byte(c.in), true)); got != c.relaxed {
			t.Errorf("relaxed(%q) = %q, erwartet %q", c.in, got, c.relaxed)
		}
	}
}

func TestDKIMStripB(t *testing.T) {
	cases := map[string]string{
		"DKIM-Signature: a=1; b=abc; bh=xyz":       "DKIM-Signature: a=1; b=; bh=xyz",
		"DKIM-Signature: bh=xyz;\r\n b = ab\r\n c": "DKIM-Signature: bh=xyz;\r\n b =",
		"DKIM-Signature: b=abc;":                   "DKIM-Signature: b=;",
	}
	for in, want := range cases {
		if got := dkimStripB(in); got != want {
			t.Errorf("dkimStripB(%q) = %q, erwartet %q", in, got, want)
		}
	}
}

// RFC 8463 Anhang A: echte Testvektoren für Ed25519 und RSA (gleiche Mail, zwei Signaturen).
const rfc8463Mail = `DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :
 subject : date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus
 Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=test; t=1528637909; h=from : to : subject :
 date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3
 DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz
 dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game.  Are you hungry yet?

Joe.

`

var rfc8463DNS = fakeDNS{
	"brisbane._domainkey.football.example.com": {"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="},
	"test._domainkey.football.example.com": {"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR" +
		"iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC" +
		"DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3" +
		"Ip3G+2kryOTIKT+l/K4w3QIDAQAB"},
}

func TestDKIMRFC8463(t *testing.T) {
	verify := func(msg string, idx int) error {
		m, err := dkimParse([]byte(msg))
		if err != nil {
			return err
		}
		sig, err := dkimParseSig(m.fields[idx].value)
		if err != nil {
			return err
		}
		return dkimCheck(context.Background(), m, idx, sig, rfc8463DNS.lookup)
	}
	for idx, name := range []string{"ed25519", "rsa"} {
		t.Run(name, func(t *testing.T) {
			if err := verify(rfc8463Mail, idx); err != nil {
				t.Fatal(err)
			}
			if verify(strings.Replace(rfc8463Mail, "hungry", "Hungry", 1), idx) == nil {
				t.Fatal("geänderter body angenommen")
			}
			if verify(strings.Replace(rfc8463Mail, "dinner ready", "dinner  ready", 1), idx) != nil {
				t.Fatal("relaxed: zusätzlicher leerraum im header abgelehnt")
			}
			if verify(strings.Replace(rfc8463Mail, "Joe SixPack <joe@", "Joe SixPack <jo@", 1), idx) == nil {
				t.Fatal("geändertes from angenommen")
			}
		})
	}
	// Die ganze Prüfung: mit passendem To, Betreff und Zeit angenommen, mit unseren Werten nicht.
	now := time.Unix(1528637909, 0)
	if _, err := checkSignedMail(context.Background(), []byte(rfc8463Mail), "suzie@shopping.example.net", "Is dinner ready?", now, rfc8463DNS.lookup); err != nil {
		t.Fatalf("mit passendem betreff und zeit abgelehnt: %v", err)
	}
	if _, err := checkSignedMail(context.Background(), []byte(rfc8463Mail), testToken, testSubject, testNow, rfc8463DNS.lookup); err == nil {
		t.Fatal("rfc-mail mit falschem betreff angenommen")
	}
}

func TestNormAddr(t *testing.T) {
	ok := map[string]string{
		"Alice@Example.COM":  "alice@example.com",
		"a.b+tag@x.y":        "a.b+tag@x.y",
		"v-abc@mailcover.de": "v-abc@mailcover.de",
		"x@localhost":        "x@localhost",
		"o'neil@example.com": "o'neil@example.com",
		strings.Repeat("a", 240) + "@example.com": strings.Repeat("a", 240) + "@example.com",
	}
	for in, want := range ok {
		if got, good := normAddr(in); !good || got != want {
			t.Errorf("normAddr(%q) = %q, %v", in, got, good)
		}
	}
	bad := []string{
		"", "a", "@x.y", "a@", "a@b@c", `"a"@b.c`, "a b@c.d", " a@b.c", "a@b.c ", "a\t@b.c",
		"jürgen@example.com", "a@exämple.com", "a@.b", "a@b.", "a@b..c", "<a@b.c>", "a,b@c.d",
		"a@[1.2.3.4]", "a\x00@b.c", "a\x7f@b.c", strings.Repeat("a", 243) + "@example.com",
	}
	for _, in := range bad {
		if got, good := normAddr(in); good {
			t.Errorf("normAddr(%q) = %q, erwartet Fehler", in, got)
		}
	}
}

func FuzzCheckSignedMail(f *testing.F) {
	dns := testDNS()
	f.Add([]byte(signMail(f, baseMail(""), edSig())))
	f.Add([]byte(signMail(f, baseMail(""), tsig{key: testEdKey, s: "ed", canon: "simple/simple", t: -1})))
	f.Add([]byte(rfc8463Mail))
	f.Add([]byte("From: a@b\n\n"))
	f.Add([]byte("DKIM-Signature: b=;b=;\n"))
	f.Fuzz(func(t *testing.T, msg []byte) {
		from, err := checkSignedMail(context.Background(), msg, testToken, testSubject, testNow, dns.lookup)
		if err == nil {
			if n, ok := normAddr(from); !ok || n != from {
				t.Fatalf("ergebnis nicht normalisiert: %q", from)
			}
		}
		normAddr(string(msg))
		if m, err := dkimParse(msg); err == nil {
			for i := range m.fields {
				if sig, err := dkimParseSig(m.fields[i].value); err == nil {
					dkimCheck(context.Background(), m, i, sig, dns.lookup)
				}
			}
		}
	})
}

func TestDKIMTempDNS(t *testing.T) {
	to := "x-abc@mailcover.test"
	msg := signedMail(t, "alice@example.com", to, "mailcover code")
	down := func(_ context.Context, name string) ([]string, error) {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	if _, err := checkSignedMail(context.Background(), []byte(msg), to, "mailcover code", time.Now(), down); !errors.Is(err, errDKIMTemp) {
		t.Fatalf("SERVFAIL: %v", err)
	}
	gone := func(_ context.Context, name string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	if _, err := checkSignedMail(context.Background(), []byte(msg), to, "mailcover code", time.Now(), gone); err == nil || errors.Is(err, errDKIMTemp) {
		t.Fatalf("NXDOMAIN: %v", err)
	}
	// retryTXT: erst zwei Fehler, dann die Antwort aus dem warmen Cache
	n := 0
	flaky := retryTXT(func(ctx context.Context, name string) ([]string, error) {
		if n++; n < 3 {
			return nil, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
		}
		return testDNS().lookup(ctx, name)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := checkSignedMail(ctx, []byte(msg), to, "mailcover code", time.Now(), flaky); err != nil || n != 3 {
		t.Fatalf("retry: %v nach %d", err, n)
	}
	// NXDOMAIN wird nicht wiederholt
	n = 0
	once := retryTXT(func(_ context.Context, name string) ([]string, error) { n++; return gone(nil, name) })
	if _, err := once(ctx, "x"); err == nil || n != 1 {
		t.Fatalf("nxdomain wiederholt: %d", n)
	}
}
