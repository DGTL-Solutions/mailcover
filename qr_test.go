package main

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Echte Monero-Adressen sind 95 (Standard) bzw. 106 Zeichen (integriert) lang.
const qrTestURI = "monero:4Ad1x8bqkMYM3tE3wYvF4Gn1GGMmbbrSEoLbfjRpUHH2W9u3tsDGbsuK2ktRBBHtkKbTqbnUwk6EyhsdT8B4Wx7Xs5U3JQMNYSjZ2ZgTRF?tx_amount=0.015"

func TestQRSizes(t *testing.T) {
	for n, want := range map[int]int{1: 21, 14: 21, 15: 25, 120: 45, 131: 49, 213: 57} {
		q, err := qrEncode(bytes.Repeat([]byte("a"), n))
		if err != nil || q.size != want {
			t.Fatalf("%d Byte: Größe %v, %v, erwartet %d", n, q, err, want)
		}
	}
	if _, err := qrEncode(make([]byte, 214)); err != errQRTooLong {
		t.Fatal("zu lang angenommen")
	}
	q, _ := qrEncode([]byte(qrTestURI))
	s := q.String()
	if lines := strings.Count(s, "\n"); lines != (q.size+8+1)/2 {
		t.Fatalf("%d Zeilen", lines)
	}
}

// TestQRDecode liest die Codes mit zbarimg zurück, wenn es installiert ist.
func TestQRDecode(t *testing.T) {
	zbar, err := exec.LookPath("zbarimg")
	if err != nil {
		t.Skip("zbarimg fehlt")
	}
	for _, s := range []string{"x", "mailcover", qrTestURI, strings.Repeat("Zz9", 40), strings.Repeat("q", 213)} {
		q, err := qrEncode([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		const scale, quiet = 4, 4
		n := (q.size + 2*quiet) * scale
		img := image.NewGray(image.Rect(0, 0, n, n))
		for y := range n {
			for x := range n {
				mx, my := x/scale-quiet, y/scale-quiet
				c := color.Gray{255}
				if mx >= 0 && my >= 0 && mx < q.size && my < q.size && q.dark[my][mx] {
					c = color.Gray{0}
				}
				img.SetGray(x, y, c)
			}
		}
		f := filepath.Join(t.TempDir(), "qr.png")
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(zbar, "--raw", "-q", f).Output()
		if err != nil || strings.TrimSuffix(string(out), "\n") != s {
			t.Fatalf("Version %d: %q gelesen, %v", (q.size-17)/4, out, err)
		}
	}
}
