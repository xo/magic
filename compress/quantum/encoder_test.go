package quantum

import (
	"encoding/binary"
)

// tail is the number of bits that follow the last bit of the coder in a
// frame: the 16 bits that the decoder reads ahead, and 2 more. 7z fails on a
// frame whose length is not that number of bits, filled to a whole byte.
const tail = 16 + 2

// token is a literal, when length is 0, or a match.
type token struct {
	lit            byte
	length, offset int
}

// encoder writes the frames of a stream of Quantum for the tests. It is the
// opposite of coder, from the page that the package names: an arithmetic
// coder with 16 bits, which counts the bits that must follow the next one.
type encoder struct {
	models    models
	low, high uint32
	follow    int
	out       []byte
	acc       byte
	n         int
	window    int
}

func newEncoder(window int) *encoder {
	e := &encoder{window: window}
	e.models.reset(window)
	return e
}

func (e *encoder) raw(b uint32) {
	e.acc = e.acc<<1 | byte(b)
	if e.n++; e.n == 8 {
		e.out = append(e.out, e.acc)
		e.acc, e.n = 0, 0
	}
}

func (e *encoder) bit(b uint32) {
	e.raw(b)
	for ; e.follow > 0; e.follow-- {
		e.raw(b ^ 1)
	}
}

// symbol writes the symbol s of m.
func (e *encoder) symbol(m *model, s int) {
	i := 0
	for int(m.sym[i]) != s {
		i++
	}
	size, total := e.high-e.low+1, uint32(m.cum[0])
	e.high = e.low + uint32(m.cum[i])*size/total - 1
	e.low += uint32(m.cum[i+1]) * size / total
	for {
		switch {
		case e.high < 0x8000:
			e.bit(0)
		case e.low >= 0x8000:
			e.bit(1)
			e.low -= 0x8000
			e.high -= 0x8000
		case e.low >= 0x4000 && e.high < 0xC000:
			e.follow++
			e.low -= 0x4000
			e.high -= 0x4000
		default:
			m.update(i)
			return
		}
		e.low <<= 1
		e.high = e.high<<1 | 1
	}
}

// rawBits are extra bits of a match. The decoder reads them after the 16 bits, and the
// bits that follow, of its arithmetic coder. So the bits go into the stream
// at that place, and the bits of the coder go around them.
//
// The decoder has read 16 bits at the start and one for each shift. The bits
// that the encoder wrote and the bits that follow count the same shifts. So
// the raw bits come 16 bits after the place of the next bit of the coder.
type rawBits struct {
	at int // the number of the shifts of the coder before the raw bits
	v  uint32
	k  int
}

// frame writes the tokens as one frame.
func (e *encoder) frame(tokens []token) []byte {
	e.low, e.high, e.follow = 0, 0xFFFF, 0
	e.out, e.acc, e.n = nil, 0, 0
	var raws []rawBits
	shifts := func() int { return len(e.out)*8 + e.n + e.follow }
	extra := func(v uint32, k uint8) {
		if k > 0 {
			raws = append(raws, rawBits{shifts(), v, int(k)})
		}
	}
	position := func(m *model, offset int) {
		slot := slotOf(positionBase[:], uint32(offset-1))
		e.symbol(m, slot)
		extra(uint32(offset-1)-positionBase[slot], positionExtra[slot])
	}
	for _, t := range tokens {
		switch t.length {
		case 0:
			e.symbol(&e.models.selector, int(t.lit>>6))
			e.symbol(&e.models.literal[t.lit>>6], int(t.lit))
		case 3, 4:
			e.symbol(&e.models.selector, t.length+1)
			position(&e.models.position[t.length-3], t.offset)
		default:
			e.symbol(&e.models.selector, 6)
			slot := 0
			for slot < 26 && int(lengthBase[slot+1]) <= t.length-5 {
				slot++
			}
			e.symbol(&e.models.length, slot)
			extra(uint32(t.length-5)-uint32(lengthBase[slot]), lengthExtra[slot])
			position(&e.models.position[2], t.offset)
		}
	}
	total := shifts()
	e.follow++
	if e.low < 0x4000 {
		e.bit(0)
	} else {
		e.bit(1)
	}
	for len(e.out)*8+e.n < total+tail || e.n != 0 {
		e.raw(0)
	}
	// Put the raw bits 16 bits after their places in the stream.
	coded, out := e.out, []byte(nil)
	var acc byte
	n := 0
	put := func(b byte) {
		acc = acc<<1 | b
		if n++; n == 8 {
			out = append(out, acc)
			acc, n = 0, 0
		}
	}
	p := 0
	for _, r := range raws {
		for ; p < r.at+16; p++ {
			put(coded[p/8] >> (7 - p%8) & 1)
		}
		for i := r.k - 1; i >= 0; i-- {
			put(byte(r.v >> i & 1))
		}
	}
	for ; p < total+tail; p++ {
		put(coded[p/8] >> (7 - p%8) & 1)
	}
	for n != 0 {
		put(0)
	}
	return out
}

func slotOf(base []uint32, v uint32) int {
	s := 0
	for s+1 < len(base) && base[s+1] <= v {
		s++
	}
	return s
}

// allowed reports whether a stream with the window can hold the match.
func allowed(window, length, offset int) bool {
	slot := slotOf(positionBase[:], uint32(offset-1))
	most := 2 * window
	switch length {
	case 3:
		most = min(most, 24)
	case 4:
		most = min(most, 36)
	}
	return slot < most
}

// expand returns the text of the tokens after the text before.
func expand(text []byte, tokens []token) []byte {
	for _, t := range tokens {
		if t.length == 0 {
			text = append(text, t.lit)
		}
		for range t.length {
			text = append(text, text[len(text)-t.offset])
		}
	}
	return text
}

// tokenize finds matches in text, and returns the tokens of each frame.
func tokenize(text []byte, window int) [][]token {
	var frames [][]token
	last := map[[3]byte]int{}
	add := func(p int) {
		if p+3 <= len(text) {
			last[[3]byte(text[p:])] = p
		}
	}
	for start := 0; start < len(text); start += FrameSize {
		end := min(start+FrameSize, len(text))
		var tokens []token
		for p := start; p < end; {
			length, offset := 0, 0
			if p+3 <= end {
				if q, ok := last[[3]byte(text[p:])]; ok && p-q <= 1<<window {
					offset = p - q
					for length < 259 && p+length < end && text[q+length] == text[p+length] {
						length++
					}
				}
			}
			if length < 3 || !allowed(window, length, offset) {
				tokens = append(tokens, token{lit: text[p]})
				add(p)
				p++
				continue
			}
			tokens = append(tokens, token{length: length, offset: offset})
			for range length {
				add(p)
				p++
			}
		}
		frames = append(frames, tokens)
	}
	return frames
}

// file is a file of a cabinet: its name, and its number of bytes.
type file struct {
	name string
	size int
}

// cabinet returns a CAB archive of files, with one folder of Quantum. Each
// block holds one frame, whose sizes after decoding are in sizes.
func cabinet(files []file, window int, frames [][]byte, sizes []int) []byte {
	le16, le32 := binary.LittleEndian.AppendUint16, binary.LittleEndian.AppendUint32
	var data, entries []byte
	for i, f := range frames {
		h := le16(le16(nil, uint16(len(f))), uint16(sizes[i]))
		data = le32(data, checksum(h, checksum(f, 0)))
		data = append(append(data, h...), f...)
	}
	off := 0
	for _, f := range files {
		entries = le32(le32(entries, uint32(f.size)), uint32(off))
		// The folder, the date 2025-01-01, the time and the attribute of
		// an archive.
		entries = le16(le16(le16(le16(entries, 0), 0x5A21), 0), 0x20)
		entries = append(append(entries, f.name...), 0)
		off += f.size
	}
	const header = 36 + 8
	start := header + len(entries)
	b := le32([]byte("MSCF"), 0)
	b = le32(le32(b, uint32(start+len(data))), 0)
	b = le32(le32(b, header), 0)
	b = append(b, 3, 1) // version 1.3
	b = le16(le16(b, 1), uint16(len(files)))
	b = le16(le16(le16(b, 0), 0), 0) // flags, set, and index in the set
	b = le16(le32(b, uint32(start)), uint16(len(frames)))
	b = le16(b, uint16(2|1<<4|window<<8))
	return append(append(b, entries...), data...)
}

// checksum is the checksum of a block of a CAB archive: the XOR of its words,
// and of the bytes that are left, the first one highest.
func checksum(b []byte, sum uint32) uint32 {
	for ; len(b) >= 4; b = b[4:] {
		sum ^= binary.LittleEndian.Uint32(b)
	}
	var last uint32
	for _, c := range b {
		last = last<<8 | uint32(c)
	}
	return sum ^ last
}

// encode returns the frames of a stream that holds the tokens of frames, and
// the size of each frame after decoding.
func encode(window int, frames [][]token) (out [][]byte, sizes []int) {
	e := newEncoder(window)
	for _, f := range frames {
		out = append(out, e.frame(f))
		n := 0
		for _, t := range f {
			n += max(1, t.length)
		}
		sizes = append(sizes, n)
	}
	return out, sizes
}
