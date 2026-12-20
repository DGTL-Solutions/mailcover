package main

import (
	"errors"
	"strings"
)

// QR-Code für die Zahlungsadresse bei buy: Byte-Modus, Fehlerkorrektur M, Version 1 bis 10.
// Mehr braucht ein monero:-Link nicht (rund 130 Byte). Nach ISO/IEC 18004.

// qrVersions: je Version Fehlerkorrektur-Bytes pro Block und die Datenlänge jedes Blocks (Stufe M).
var qrVersions = [...]struct {
	ec     int
	blocks []int
}{
	{10, []int{16}},
	{16, []int{28}},
	{26, []int{44}},
	{18, []int{32, 32}},
	{24, []int{43, 43}},
	{16, []int{27, 27, 27, 27}},
	{18, []int{31, 31, 31, 31}},
	{22, []int{38, 38, 39, 39}},
	{22, []int{36, 36, 36, 37, 37}},
	{26, []int{43, 43, 43, 43, 44}},
}

var qrAlign = [...][]int{nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50}}

var errQRTooLong = errors.New("qr: zu lang")

type qrCode struct {
	size     int
	dark     [][]bool
	function [][]bool
}

// qrEncode baut den QR-Code für data mit der kleinsten passenden Version.
func qrEncode(data []byte) (*qrCode, error) {
	ver := 0
	for v := 1; v <= len(qrVersions); v++ {
		capacity := 0
		for _, n := range qrVersions[v-1].blocks {
			capacity += n
		}
		lenBits := 8
		if v >= 10 {
			lenBits = 16
		}
		if 4+lenBits+8*len(data) <= 8*capacity {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, errQRTooLong
	}
	q := &qrCode{size: 17 + 4*ver}
	q.dark = make([][]bool, q.size)
	q.function = make([][]bool, q.size)
	for i := range q.dark {
		q.dark[i] = make([]bool, q.size)
		q.function[i] = make([]bool, q.size)
	}
	q.drawFunctions(ver)
	q.drawCodewords(qrCodewords(ver, data))

	// Die Maske mit der kleinsten Strafe nehmen (Anhang: Bewertung nach 7.8.3)
	best, bestPenalty := 0, -1
	for m := 0; m < 8; m++ {
		q.applyMask(m)
		q.drawFormat(m)
		if p := q.penalty(); bestPenalty < 0 || p < bestPenalty {
			best, bestPenalty = m, p
		}
		q.applyMask(m)
	}
	q.applyMask(best)
	q.drawFormat(best)
	return q, nil
}

// qrCodewords: Daten im Byte-Modus mit Füllbytes, in Blöcke geteilt, mit Reed-Solomon, verschränkt.
func qrCodewords(ver int, data []byte) []byte {
	spec := qrVersions[ver-1]
	capacity := 0
	for _, n := range spec.blocks {
		capacity += n
	}
	var bits []bool
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, v>>i&1 == 1)
		}
	}
	put(0b0100, 4)
	if ver >= 10 {
		put(len(data), 16)
	} else {
		put(len(data), 8)
	}
	for _, b := range data {
		put(int(b), 8)
	}
	put(0, min(4, 8*capacity-len(bits)))
	put(0, (8-len(bits)%8)%8)
	for pad := 0xEC; len(bits) < 8*capacity; pad ^= 0xEC ^ 0x11 {
		put(pad, 8)
	}
	all := make([]byte, capacity)
	for i, b := range bits {
		if b {
			all[i/8] |= 0x80 >> (i % 8)
		}
	}

	div := rsDivisor(spec.ec)
	var blocks, eccs [][]byte
	for _, n := range spec.blocks {
		blocks = append(blocks, all[:n])
		eccs = append(eccs, rsRemainder(all[:n], div))
		all = all[n:]
	}
	var out []byte
	for i := 0; i < spec.blocks[len(spec.blocks)-1]; i++ {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := 0; i < spec.ec; i++ {
		for _, e := range eccs {
			out = append(out, e[i])
		}
	}
	return out
}

func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x11D
		z ^= int(y>>i&1) * int(x)
	}
	return byte(z)
}

// rsDivisor: Generatorpolynom vom Grad deg, ohne den führenden Koeffizienten.
func rsDivisor(deg int) []byte {
	r := make([]byte, deg)
	r[deg-1] = 1
	root := byte(1)
	for range deg {
		for j := range r {
			r[j] = gfMul(r[j], root)
			if j+1 < len(r) {
				r[j] ^= r[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return r
}

func rsRemainder(data, div []byte) []byte {
	r := make([]byte, len(div))
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i := range r {
			r[i] ^= gfMul(div[i], f)
		}
	}
	return r
}

func (q *qrCode) set(x, y int, dark bool) {
	q.dark[y][x] = dark
	q.function[y][x] = true
}

func (q *qrCode) drawFunctions(ver int) {
	for i := range q.size {
		q.set(6, i, i%2 == 0)
		q.set(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {q.size - 4, 3}, {3, q.size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := c[0]+dx, c[1]+dy
				if x >= 0 && x < q.size && y >= 0 && y < q.size {
					d := max(abs(dx), abs(dy))
					q.set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	pos := qrAlign[ver-1]
	for i, x := range pos {
		for j, y := range pos {
			last := len(pos) - 1
			if i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					q.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	q.drawFormat(0) // reserviert die Felder, die echten Bits kommen nach der Maskenwahl
	if ver >= 7 {
		rem := ver
		for range 12 {
			rem = rem<<1 ^ (rem>>11)*0x1F25
		}
		bits := ver<<12 | rem
		for i := range 18 {
			a, b := q.size-11+i%3, i/3
			q.set(a, b, bits>>i&1 == 1)
			q.set(b, a, bits>>i&1 == 1)
		}
	}
}

// drawFormat schreibt Fehlerkorrekturstufe M (00) und Maske in beide Formatfelder.
func (q *qrCode) drawFormat(mask int) {
	data := mask // Stufe M hat die Bits 00
	rem := data
	for range 10 {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := 0; i <= 5; i++ {
		q.set(8, i, bit(i))
	}
	q.set(8, 7, bit(6))
	q.set(8, 8, bit(7))
	q.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		q.set(14-i, 8, bit(i))
	}
	for i := range 8 {
		q.set(q.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		q.set(8, q.size-15+i, bit(i))
	}
	q.set(8, q.size-8, true)
}

func (q *qrCode) drawCodewords(data []byte) {
	i := 0
	for right := q.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := range q.size {
			for j := range 2 {
				x, y := right-j, vert
				if (right+1)&2 == 0 {
					y = q.size - 1 - vert
				}
				if !q.function[y][x] && i < 8*len(data) {
					q.dark[y][x] = data[i/8]>>(7-i%8)&1 == 1
					i++
				}
			}
		}
	}
}

func (q *qrCode) applyMask(m int) {
	for y := range q.size {
		for x := range q.size {
			var flip bool
			switch m {
			case 0:
				flip = (x+y)%2 == 0
			case 1:
				flip = y%2 == 0
			case 2:
				flip = x%3 == 0
			case 3:
				flip = (x+y)%3 == 0
			case 4:
				flip = (x/3+y/2)%2 == 0
			case 5:
				flip = x*y%2+x*y%3 == 0
			case 6:
				flip = (x*y%2+x*y%3)%2 == 0
			case 7:
				flip = ((x+y)%2+x*y%3)%2 == 0
			}
			if flip && !q.function[y][x] {
				q.dark[y][x] = !q.dark[y][x]
			}
		}
	}
}

// penalty bewertet eine Maske: lange Läufe, 2x2-Flächen, finderähnliche Muster, Hell-Dunkel-Verhältnis.
func (q *qrCode) penalty() int {
	p, darkCount := 0, 0
	at := func(x, y int, col bool) bool {
		if col {
			return q.dark[x][y]
		}
		return q.dark[y][x]
	}
	for _, col := range []bool{false, true} {
		for y := range q.size {
			run := 0
			var line strings.Builder
			for x := range q.size {
				d := at(x, y, col)
				if x > 0 && d == at(x-1, y, col) {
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
			if q.dark[y][x] {
				darkCount++
			}
			if x > 0 && y > 0 {
				d := q.dark[y][x]
				if d == q.dark[y-1][x] && d == q.dark[y][x-1] && d == q.dark[y-1][x-1] {
					p += 3
				}
			}
		}
	}
	total := q.size * q.size
	k := (abs(darkCount*20-total*10) + total - 1) / total
	return p + 10*max(0, k-1)
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// String zeichnet den Code mit Halbblöcken: zwei Modulzeilen je Textzeile, schwarz auf weiß
// (feste Farben, damit er auch in dunklen Terminals richtig herum lesbar ist), mit Ruhezone.
func (q *qrCode) String() string {
	const quiet = 4
	n := q.size + 2*quiet
	dark := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < q.size && y < q.size && q.dark[y][x]
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		b.WriteString("\x1b[30;107m")
		for x := range n {
			top, bottom := dark(x, y), y+1 < n && dark(x, y+1)
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}
