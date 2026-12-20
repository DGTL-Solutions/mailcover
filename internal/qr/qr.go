// Package qr encodes QR codes and renders them as text for a terminal.
package qr

import (
	"errors"
	"math/bits"
	"strings"
)

// QR code for the payment address in buy: byte mode, error correction M, versions 1 to 10.
// A monero: link needs no more than that (about 130 bytes). Per ISO/IEC 18004.

// qrVersions: per version, error correction bytes per block and the data length of each block (level M).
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

var errQRTooLong = errors.New("qr: too long")

const (
	maxQRSize      = 57 // Version 10: 17 + 4*10
	maxQRCapacity  = 216
	maxQRBlocks    = 5
	maxQRECC       = 26
	maxQRCodewords = maxQRCapacity + maxQRBlocks*maxQRECC
)

var (
	gfExp      [510]byte
	gfLog      [256]byte
	qrDivisors [maxQRECC + 1][]byte
	qrMaskRow  [8][12]uint64
)

func init() {
	v := 1
	for i := range 255 {
		gfExp[i] = byte(v)
		gfExp[i+255] = byte(v)
		gfLog[v] = byte(i)
		v <<= 1
		if v >= 0x100 {
			v ^= 0x11D
		}
	}
	for _, spec := range qrVersions {
		if qrDivisors[spec.ec] == nil {
			qrDivisors[spec.ec] = rsDivisor(spec.ec)
		}
	}
	for m := range 8 {
		for y := range 12 {
			var mask uint64
			for x := range maxQRSize {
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
				if flip {
					mask |= uint64(1) << x
				}
			}
			qrMaskRow[m][y] = mask
		}
	}
}

type Code struct {
	size     int
	dark     [maxQRSize]uint64
	function [maxQRSize]uint64
}

func (q *Code) at(x, y int) bool {
	return (q.dark[y]>>x)&1 != 0
}

// Encode builds the QR code for data with the smallest version that fits.
func Encode(data []byte) (*Code, error) {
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
	q := &Code{size: 17 + 4*ver}
	q.drawFunctions(ver)
	var cwBuf [maxQRCodewords]byte
	q.drawCodewords(qrCodewords(ver, data, cwBuf[:0]))

	// Take the mask with the lowest penalty (annex: evaluation per 7.8.3)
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

// qrCodewords: data in byte mode with pad bytes, split into blocks, with Reed-Solomon, interleaved.
func qrCodewords(ver int, data, dst []byte) []byte {
	spec := qrVersions[ver-1]
	capacity := 0
	for _, n := range spec.blocks {
		capacity += n
	}
	var allBuf [maxQRCapacity]byte
	all := allBuf[:capacity]
	var pos int
	if ver >= 10 {
		all[0] = 0x40 | byte(len(data)>>12)
		all[1] = byte(len(data) >> 4)
		all[2] = byte(len(data) << 4)
		pos = 2
	} else {
		all[0] = 0x40 | byte(len(data)>>4)
		all[1] = byte(len(data) << 4)
		pos = 1
	}
	for _, b := range data {
		all[pos] |= b >> 4
		pos++
		all[pos] = b << 4
	}
	pos++ // 4-bit terminator 0000 sits in the low nibble of all[pos-1]
	for pad := byte(0xEC); pos < capacity; pos++ {
		all[pos] = pad
		pad ^= 0xEC ^ 0x11
	}

	div := qrDivisors[spec.ec]
	var eccBuf [maxQRBlocks * maxQRECC]byte
	var blockOff [maxQRBlocks]int
	off := 0
	for bi, n := range spec.blocks {
		blockOff[bi] = off
		rsRemainder(all[off:off+n], div, eccBuf[bi*spec.ec:(bi+1)*spec.ec])
		off += n
	}
	out := dst[:0]
	for i := range spec.blocks[len(spec.blocks)-1] {
		for bi, n := range spec.blocks {
			if i < n {
				out = append(out, all[blockOff[bi]+i])
			}
		}
	}
	for i := range spec.ec {
		for bi := range spec.blocks {
			out = append(out, eccBuf[bi*spec.ec+i])
		}
	}
	return out
}

func gfMul(x, y byte) byte {
	if x == 0 || y == 0 {
		return 0
	}
	return gfExp[int(gfLog[x])+int(gfLog[y])]
}

// rsDivisor: generator polynomial of degree deg, without the leading coefficient.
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

func rsRemainder(data, div, r []byte) {
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		if f == 0 {
			continue
		}
		lf := int(gfLog[f])
		for i, d := range div {
			if d != 0 {
				r[i] ^= gfExp[int(gfLog[d])+lf]
			}
		}
	}
}

func (q *Code) set(x, y int, dark bool) {
	bit := uint64(1) << x
	q.function[y] |= bit
	if dark {
		q.dark[y] |= bit
	} else {
		q.dark[y] &^= bit
	}
}

func (q *Code) drawFunctions(ver int) {
	for i := range q.size {
		q.set(6, i, i%2 == 0)
		q.set(i, 6, i%2 == 0)
	}
	for _, c := range [3][2]int{{3, 3}, {q.size - 4, 3}, {3, q.size - 4}} {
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
	q.drawFormat(0) // reserves the fields, the real bits come after the mask is chosen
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

// drawFormat writes error correction level M (00) and the mask into both format fields.
func (q *Code) drawFormat(mask int) {
	data := mask // level M has the bits 00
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

func (q *Code) drawCodewords(data []byte) {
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
				bit := uint64(1) << x
				if q.function[y]&bit == 0 && i < 8*len(data) {
					if data[i/8]>>(7-i%8)&1 == 1 {
						q.dark[y] |= bit
					}
					i++
				}
			}
		}
	}
}

func (q *Code) applyMask(m int) {
	rowMask := (uint64(1) << q.size) - 1
	for y := range q.size {
		q.dark[y] ^= qrMaskRow[m][y%12] & rowMask &^ q.function[y]
	}
}

// linePenalty computes QR penalty rules 1 (runs >= 5) and 3 (finder-like 1011101
// with 4 leading or trailing light modules) on a single row or column bitboard.
func linePenalty(r, rowMask uint64) int {
	// Rule 1: each run of length L >= 5 scores L-2 = (L-4) + 2.
	// d5/l5 mark L-4 consecutive bits per run; dark and light runs are separated by >= 5 bits.
	d5 := r & (r >> 1) & (r >> 2) & (r >> 3) & (r >> 4)
	l := (^r) & rowMask
	l5 := l & (l >> 1) & (l >> 2) & (l >> 3) & (l >> 4)
	runs := d5 | l5
	p := bits.OnesCount64(runs) + 2*bits.OnesCount64(runs&^(runs>>1))

	// Rule 3: 00001011101 and 10111010000 in "0000" + line + "0000".
	// Neither 11-bit pattern can self-overlap, so bit count equals strings.Count.
	core := r & (^r >> 1) & (r >> 2) & (r >> 3) & (r >> 4) & (^r >> 5) & (r >> 6)
	if core != 0 {
		w := r << 4
		z4w := (^w) & (^w >> 1) & (^w >> 2) & (^w >> 3)
		z4r := (^r >> 7) & (^r >> 8) & (^r >> 9) & (^r >> 10)
		p += 40 * (bits.OnesCount64(core&z4w) + bits.OnesCount64(core&z4r))
	}
	return p
}

// penalty scores a mask: long runs, 2x2 blocks, finder-like patterns, dark/light ratio.
func (q *Code) penalty() int {
	size := q.size
	rowMask := (uint64(1) << size) - 1
	p, darkCount := 0, 0
	var cols [maxQRSize]uint64

	for y := range size {
		r := q.dark[y]
		darkCount += bits.OnesCount64(r)
		p += linePenalty(r, rowMask)
		if y > 0 {
			prev := q.dark[y-1]
			d2 := r & prev
			l2 := (^r) & (^prev) & rowMask
			p += 3 * bits.OnesCount64((d2&(d2>>1))|(l2&(l2>>1)))
		}
		for b := r; b != 0; b &= b - 1 {
			cols[bits.TrailingZeros64(b)] |= uint64(1) << y
		}
	}
	for x := range size {
		p += linePenalty(cols[x], rowMask)
	}

	total := size * size
	k := (abs(darkCount*20-total*10) + total - 1) / total
	return p + 10*max(0, k-1)
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// String draws the code with half blocks: two module rows per text line, black on white
// (fixed colors, so it reads the right way round in dark terminals too), with a quiet zone.
func (q *Code) String() string {
	const quiet = 4
	n := q.size + 2*quiet
	var b strings.Builder
	b.Grow(((n + 1) / 2) * (22 + 3*q.size))
	for y := 0; y < n; y += 2 {
		b.WriteString("\x1b[30;107m    ")
		r0, r1 := y-quiet, y+1-quiet
		var row0, row1 uint64
		if r0 >= 0 && r0 < q.size {
			row0 = q.dark[r0]
		}
		if r1 >= 0 && r1 < q.size {
			row1 = q.dark[r1]
		}
		for x := range q.size {
			top := (row0>>x)&1 != 0
			bottom := (row1>>x)&1 != 0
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
		b.WriteString("    \x1b[0m\n")
	}
	return b.String()
}
