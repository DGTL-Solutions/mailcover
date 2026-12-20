package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
				if mx >= 0 && my >= 0 && mx < q.size && my < q.size && q.at(mx, my) {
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

var benchQRSink string

func benchmarkQREncode(b *testing.B, data []byte) {
	b.ReportAllocs()
	for b.Loop() {
		q, err := qrEncode(data)
		if err != nil {
			b.Fatal(err)
		}
		benchQRSink = q.String()
	}
}

func BenchmarkQREncodeURI(b *testing.B) {
	benchmarkQREncode(b, []byte(qrTestURI))
}

func BenchmarkQREncodeSmall(b *testing.B) {
	benchmarkQREncode(b, []byte("mailcover"))
}

func BenchmarkQREncodeMax(b *testing.B) {
	benchmarkQREncode(b, bytes.Repeat([]byte("q"), 213))
}

func qrMatrixSHA256(q *qrCode) string {
	h := sha256.New()
	row := make([]byte, q.size)
	for y := range q.size {
		for x := range q.size {
			if q.at(x, y) {
				row[x] = '1'
			} else {
				row[x] = '0'
			}
		}
		h.Write(row)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TestQRGolden verifies byte-for-byte identical QR module matrices and rendered
// terminal strings across all supported versions (1-10) against origin/main (2d53327).
func TestQRGolden(t *testing.T) {
	cases := []struct {
		name       string
		data       []byte
		wantSize   int
		wantMatrix string
		wantString string
	}{
		{"empty", []byte{}, 21, "de2e48177b471e1c97705057a9ff44a4c139c82cad57da6c631913ce30055fa5", "77763139fddfb73a77c04261cb31aa3649d6f615f267dfa3f8fbbc11ea94be17"},
		{"len1", []byte("a"), 21, "2e7add7dfd3288d4ed23295399f43abf38be57f9a3df265ce870eb6fa468237e", "ee87aee97c864c90a1e46946cca396830aa927697964c1a16c2a12a6fcb154aa"},
		{"len14_v1max", bytes.Repeat([]byte("a"), 14), 21, "e94fcf19f5c665a2883bfa0143787419356a5fb7748d3b0a835bfdeaf74751ab", "dc28541f6db84363a2adf697c5942baac4cec943dd21ab4dd556910f45397427"},
		{"len15_v2min", bytes.Repeat([]byte("b"), 15), 25, "6645194a5fc71ad5695020515147d212a4d7429b319cb52a8a3d1814bce36b42", "2db67b6c808716a0b0430bb7aec5d0101ec1ca7877425ff1df134b7371ba5de3"},
		{"len26_v2max", bytes.Repeat([]byte("c"), 26), 25, "9333de0f901762042033d5c9d2c35d3e2a7fc064e75793f2cb968f7eabb55fb0", "982dce22da22cee4e5653a4ba7d21c0336c520c7049fa221da114f7b04c3f675"},
		{"len42_v3max", bytes.Repeat([]byte("d"), 42), 29, "8ffd1b15bdea1b9c7d06090b49822f1b12990933240490bde828f6f0168bfa21", "4daff5eab46aaf403c90efdfe70f8e9535a716322222113abaf3e3dceb45a49a"},
		{"len62_v4max", bytes.Repeat([]byte("e"), 62), 33, "e938675b4c3c240017f539c98a5e06bee12c951109338bb1c8c5d0a6e02ff798", "bf2383ec958920be1d953e731dc05ed2087ce243221ef0a76d2fc93b7913a724"},
		{"len84_v5max", bytes.Repeat([]byte("f"), 84), 37, "5fcb00120cacf0d66452dcd80e4791a8560b3c1c6f21922a553482aa7cd43298", "c36bdbd61955cc789c0d01a06012f4ea3d190f069e9a5aa52e6233f742507f7d"},
		{"len106_v6max", bytes.Repeat([]byte("g"), 106), 41, "aec9dfe45eb13a0bff0985ac02f8e789d2f6ea40fd2c3b639e65ac5dc6edf796", "ba3169a7fb8e4360ab7ea004629c0f0d333d51640f9ea757d5124a05ef2bbca9"},
		{"len122_v7max", bytes.Repeat([]byte("h"), 122), 45, "1d7a27f735e37f24bc59ee35be5d411fdb9b337a60cd42ec5526d7e68b4fccf0", "59a599c430eb88d67317b103bc184e7f7704d4de902937c5d659649156171bd7"},
		{"uri_v8", []byte(qrTestURI), 49, "252f1dfa24b0efb64c96ca3d303a16e8cd408966aaa1d0b64a8d14a916a86018", "9063fa1b3290f5df86934a93dc8a5ccfdc2111b93558f15a7f854f3b39e56a52"},
		{"len152_v8max", bytes.Repeat([]byte("i"), 152), 49, "be676389b3a8a8818e75b63fcbe6f5d97e6cb81fcb46ae642bb6dfc871a39ee8", "ccb6257275f0f6c87c6105248f4124c641896804143302199e2dc793d55d367c"},
		{"len180_v9max", bytes.Repeat([]byte("j"), 180), 53, "1ad808124216a3e96a881211144da5266289814a5c33fbead8aebdeb087b55b3", "35b49f1d573fde4c64850a7712285299e7333003eded8cf710ed71b175c2060a"},
		{"len213_v10max", bytes.Repeat([]byte("k"), 213), 57, "56f5a588f550167cd024d6fc7d1ce246628b2ffca3a8d1cb3e72fb8cb3de0186", "d078576a9fc508068d2d5bd544beedd8ad553b0f8a6dd549d7f750a4eae9c660"},
		{"zeros_v3", make([]byte, 42), 29, "4756b42af8cb1cd1108ae121c9e1cc24e001a6160aacabd7fe606ebc9d4ce86b", "b4378567f8925d2d36d09c6f9429dcf5093b388349e372df081686873224cbee"},
		{"zeros_v8", make([]byte, 152), 49, "33b3a314511997997769a0e1b4a639c3afa9dc1ab291c3cd1c9fa5447fd7fbf3", "c70e2de95e71d88f42c24a2efe730aa8e3cefa624d90c774544eade69f5594e7"},
		{"ones_v3", bytes.Repeat([]byte{0xff}, 42), 29, "7e8a083f939bacbdd4c25e1327674eba7ef928da1422f0c0bb231a6f49ba567e", "a3f3b56639ff1931bf7be5e38f52b47a4d467e179fcefac9f55e304229ebf039"},
		{"ones_v8", bytes.Repeat([]byte{0xff}, 152), 49, "a76aa216888bb09d7e5621508bcc317470a89566443a245ff0854d8e6c9bfb0c", "81d932745534cf806dcb2e1ad3542aa0f5a5223e68468ee47a8a2f97e5fe2a20"},
		{"finder_pattern_v4", bytes.Repeat([]byte{0x05, 0xd0, 0xba, 0x00, 0x5d, 0x00}, 10), 33, "fb9fed988d7bd799f1ebb8b61bdaee3f46bec5b9854b53f1bc53dfa2e9c0b0b7", "2e41aca1bcb0acbc2b919e31c579e733ea97b10a8273da7e1714cb648077fc5c"},
		{"finder_pattern_v10", bytes.Repeat([]byte{0x05, 0xd0, 0xba, 0x00, 0x5d, 0x00, 0xaa, 0x55}, 26), 57, "2f3c04f05ced7be6281175f339ac62e86af9599e6798bd1a29eeb41ca4210e12", "f813c216a85e7c47323015771f5e5f87ed029cad4f14933cdba2a4038df04899"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, err := qrEncode(tc.data)
			if err != nil {
				t.Fatalf("qrEncode failed: %v", err)
			}
			if q.size != tc.wantSize {
				t.Fatalf("size = %d, want %d", q.size, tc.wantSize)
			}
			if got := qrMatrixSHA256(q); got != tc.wantMatrix {
				t.Fatalf("matrix sha256 = %s, want %s", got, tc.wantMatrix)
			}
			strHash := sha256.Sum256([]byte(q.String()))
			if got := hex.EncodeToString(strHash[:]); got != tc.wantString {
				t.Fatalf("string sha256 = %s, want %s", got, tc.wantString)
			}
		})
	}
}

func refPenalty(q *qrCode) int {
	p, darkCount := 0, 0
	for _, col := range []bool{false, true} {
		for y := range q.size {
			run := 0
			var line strings.Builder
			for x := range q.size {
				var d, prev bool
				if col {
					d = q.at(y, x)
					if x > 0 {
						prev = q.at(y, x-1)
					}
				} else {
					d = q.at(x, y)
					if x > 0 {
						prev = q.at(x-1, y)
					}
				}
				if x > 0 && d == prev {
					run++
				} else {
					run = 1
				}
				if run == 5 {
					p += 3
				} else if run > 5 {
					p++
				}
				if d {
					line.WriteByte('1')
				} else {
					line.WriteByte('0')
				}
			}
			s := "0000" + line.String() + "0000"
			p += 40 * (strings.Count(s, "00001011101") + strings.Count(s, "10111010000"))
		}
	}
	for y := range q.size {
		for x := range q.size {
			if q.at(x, y) {
				darkCount++
			}
			if x > 0 && y > 0 {
				d := q.at(x, y)
				if d == q.at(x, y-1) && d == q.at(x-1, y) && d == q.at(x-1, y-1) {
					p += 3
				}
			}
		}
	}
	total := q.size * q.size
	k := (abs(darkCount*20-total*10) + total - 1) / total
	return p + 10*max(0, k-1)
}

func TestQRPenaltyMatchesReference(t *testing.T) {
	patterns := []string{
		"101110100001011101000", // leading quiet + patA, overlapping patB + patA, trailing quiet + patB
		"0000101110100001011101",
		"1011101000010111010000",
		"101110100000001011101",
		"111111111111111111111",
		"000000000000000000000",
		"101010101010101010101",
	}
	for _, size := range []int{21, 49, 57} {
		for _, pat := range patterns {
			for _, transpose := range []bool{false, true} {
				q := &qrCode{size: size}
				for y := range size {
					for x := range size {
						if pat[x%len(pat)] == '1' {
							if transpose {
								q.dark[x] |= uint64(1) << y
							} else {
								q.dark[y] |= uint64(1) << x
							}
						}
					}
				}
				if got, want := q.penalty(), refPenalty(q); got != want {
					t.Fatalf("size=%d pattern %q (transpose=%v): penalty() = %d, want %d", size, pat, transpose, got, want)
				}
			}
		}
		// Deterministic pseudo-random grid check across all 8 masks.
		q := &qrCode{size: size}
		state := uint64(0x9e3779b97f4a7c15) ^ uint64(size)
		mask := (uint64(1) << size) - 1
		for y := range size {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			q.dark[y] = state & mask
		}
		if got, want := q.penalty(), refPenalty(q); got != want {
			t.Fatalf("size=%d random grid: penalty() = %d, want %d", size, got, want)
		}
	}
}
