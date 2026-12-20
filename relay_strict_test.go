package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseSTSStrict(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ok := "version: STSv1\nmode: enforce\nmx: mx.example.org\nmax_age: 604800\n"
	p := parseSTS(strings.NewReader(ok), now)
	if p == nil || !p.Enforce || len(p.MX) != 1 || !p.Expires.Equal(now.Add(604800*time.Second)) {
		t.Fatalf("gültige Policy: %+v", p)
	}
	if p := parseSTS(strings.NewReader("version: STSv1\nmode: none\nmax_age: 86400\n"), now); p == nil || p.Enforce {
		t.Fatalf("mode none: %+v", p)
	}
	for name, body := range map[string]string{
		"ohne version":    "mode: enforce\nmx: a\nmax_age: 1\n",
		"falsche version": "version: STSv2\nmode: enforce\nmx: a\nmax_age: 1\n",
		"ohne mode":       "version: STSv1\nmx: a\nmax_age: 1\n",
		"falscher mode":   "version: STSv1\nmode: strict\nmx: a\nmax_age: 1\n",
		"ohne max_age":    "version: STSv1\nmode: enforce\nmx: a\n",
		"max_age kaputt":  "version: STSv1\nmode: enforce\nmx: a\nmax_age: -1\n",
		"ohne mx":         "version: STSv1\nmode: enforce\nmax_age: 1\n",
		"doppelter mode":  "version: STSv1\nmode: testing\nmode: enforce\nmx: a\nmax_age: 1\n",
		"abgeschnitten":   "version: STSv1\nmode: enforce\nmx: a\n" + strings.Repeat("x", 70000),
	} {
		if p := parseSTS(strings.NewReader(body), now); p != nil {
			t.Errorf("%s angenommen: %+v", name, p)
		}
	}
}

func TestPublicOnly(t *testing.T) {
	for _, a := range []string{"127.0.0.1:25", "10.1.2.3:25", "192.168.1.1:443", "169.254.169.254:80",
		"100.64.0.1:25", "0.0.0.0:25", "[::1]:25", "[fe80::1]:25", "[fd00::1]:25", "[::ffff:127.0.0.1]:25", "224.0.0.1:25"} {
		if publicOnly("tcp", a, nil) == nil {
			t.Errorf("%s erlaubt", a)
		}
	}
	for _, a := range []string{"192.0.2.1:25", "198.18.0.1:25", "240.0.0.1:25", "[2001:db8::1]:25"} {
		if publicOnly("tcp", a, nil) == nil {
			t.Errorf("%s erlaubt", a)
		}
	}
	for _, a := range []string{"8.8.8.8:443", "[2a01:4f8::1]:25"} {
		if err := publicOnly("tcp", a, nil); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}
