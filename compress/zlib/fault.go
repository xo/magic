package zlib

import "math/bits"

// This file names the fault of damaged deflate data. compress/flate decodes
// the data, but gives one error for every fault, and holds back the last
// symbol of data that is cut short. So when it stops early, check reads the
// blocks again without making the output. It gives the text of zlib for the
// fault, or the number of bytes that zlib gives.
//
// check makes the checks of zlib in the order of zlib, so that the first
// fault is the same. It is written from RFC 1951 and the behavior of zlib,
// and holds no code of zlib.

// The texts of zlib for the faults of deflate data.
const (
	badBlockType   = "invalid block type"
	badStored      = "invalid stored block lengths"
	badCounts      = "too many length or distance symbols"
	badCodeLengths = "invalid code lengths set"
	badRepeat      = "invalid bit length repeat"
	badNoEnd       = "invalid code -- missing end-of-block"
	badLiterals    = "invalid literal/lengths set"
	badDistances   = "invalid distances set"
	badLiteral     = "invalid literal/length code"
	badDistance    = "invalid distance code"
	badTooFar      = "invalid distance too far back"
)

// maxBits is the length of the longest code of deflate.
const maxBits = 15

// checker is the state of check.
type checker struct {
	src   []byte
	acc   uint64 // the next n bits of src
	n     uint
	out   int // how many bytes the data has given
	limit int
	fault string

	// lit and dist are the codes of the block, and the fixed codes stay
	// in fixedLit and fixedDist after the first block that has them.
	lit, dist           code
	fixedLit, fixedDist code
	fixed               bool
}

// check reads the deflate data at the start of src until it ends, is cut
// short, has a fault, or needs room for more than limit bytes. It returns
// how many bytes zlib gives, and the text of the fault or "".
func check(src []byte, limit int) (int, string) {
	c := &checker{src: src, limit: limit}
	for last := uint32(0); last == 0; {
		if !c.need(3) {
			break
		}
		last = c.take(1)
		var ok bool
		switch c.take(2) {
		case 0:
			ok = c.stored()
		case 1:
			ok = c.fixedCodes()
		case 2:
			ok = c.dynamic()
		default:
			c.fault = badBlockType
		}
		if !ok {
			break
		}
	}
	return c.out, c.fault
}

// need reports whether src has n more bits, for n up to 32.
func (c *checker) need(n uint) bool {
	for c.n < n {
		if len(c.src) == 0 {
			return false
		}
		c.acc |= uint64(c.src[0]) << c.n
		c.src = c.src[1:]
		c.n += 8
	}
	return true
}

// take returns the next n bits, which need found.
func (c *checker) take(n uint) uint32 {
	v := uint32(c.acc & (1<<n - 1))
	c.acc >>= n
	c.n -= n
	return v
}

// fail sets the fault. It returns false, as every step that stops does.
func (c *checker) fail(s string) bool {
	c.fault = s
	return false
}

// stored reads a stored block. It reports whether the next block follows.
func (c *checker) stored() bool {
	c.take(c.n % 8)
	if !c.need(32) {
		return false
	}
	size, inv := c.take(16), c.take(16)
	if size != inv^0xffff {
		return c.fail(badStored)
	}
	// need reads whole bytes, so no bit is left here.
	n := min(int(size), len(c.src), c.limit-c.out)
	c.src = c.src[n:]
	c.out += n
	return n == int(size)
}

// code is a set of Huffman codes: how many codes have each length, and the
// symbols in the order of their codes.
type code struct {
	count  [maxBits + 1]uint16
	symbol [288]uint16
	// short is set for a set that has no code, or one code of one bit. zlib
	// accepts it, and fails on the first bit that is not a code.
	short bool
}

// init makes the set from the length of the code of each symbol. It reports
// whether the lengths use every code once. partial allows a short set.
func (h *code) init(lengths []uint8, partial bool) bool {
	*h = code{}
	for _, l := range lengths {
		h.count[l]++
	}
	used := len(lengths) - int(h.count[0])
	h.count[0] = 0
	left := 1
	for _, n := range h.count[1:] {
		left = left<<1 - int(n)
		if left < 0 {
			return false
		}
	}
	h.short = used == 0 || used == 1 && h.count[1] == 1
	if left > 0 && used > 0 && (!partial || !h.short) {
		return false
	}
	var next [maxBits + 2]uint16
	for l, n := range h.count {
		next[l+1] = next[l] + n
	}
	for s, l := range lengths {
		if l != 0 {
			h.symbol[next[l]] = uint16(s)
			next[l]++
		}
	}
	return true
}

// The results of symbol that are not a symbol.
const (
	symCut = -1 - iota // the data ends before the code does
	symBad             // the bits are no code
)

// symbol reads one symbol with the codes of h.
func (c *checker) symbol(h *code) int {
	c.need(maxBits)
	v := uint32(bits.Reverse16(uint16(c.acc)))
	first, index := 0, 0
	for l := 1; l <= maxBits; l++ {
		if uint(l) > c.n {
			return symCut
		}
		n := int(h.count[l])
		if k := int(v>>(16-l)) - first; k < n {
			c.take(uint(l))
			return int(h.symbol[index+k])
		}
		if h.short {
			c.take(1)
			return symBad
		}
		index += n
		first = (first + n) << 1
	}
	return symBad
}

// fixedCodes reads a block that has the fixed codes of RFC 1951, 3.2.6.
func (c *checker) fixedCodes() bool {
	if !c.fixed {
		var l [288]uint8
		for i := range l {
			switch {
			case i >= 144 && i < 256:
				l[i] = 9
			case i >= 256 && i < 280:
				l[i] = 7
			default:
				l[i] = 8
			}
		}
		c.fixedLit.init(l[:], false)
		for i := range 32 {
			l[i] = 5
		}
		c.fixedDist.init(l[:32], false)
		c.fixed = true
	}
	return c.codes(&c.fixedLit, &c.fixedDist)
}

// codeOrder is the order of the lengths of the codes of the lengths.
var codeOrder = [19]uint8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

// dynamic reads a block that has codes of its own.
func (c *checker) dynamic() bool {
	if !c.need(14) {
		return false
	}
	nlen, ndist, ncode := int(c.take(5))+257, int(c.take(5))+1, int(c.take(4))+4
	if nlen > 286 || ndist > 30 {
		return c.fail(badCounts)
	}
	var lengths [286 + 30]uint8
	for _, i := range codeOrder[:ncode] {
		if !c.need(3) {
			return false
		}
		lengths[i] = uint8(c.take(3))
	}
	lit, dist := &c.lit, &c.dist
	if !lit.init(lengths[:len(codeOrder)], false) {
		return c.fail(badCodeLengths)
	}
	clear(lengths[:])
	for i := 0; i < nlen+ndist; {
		s := c.symbol(lit)
		switch {
		case s == symCut:
			return false
		case s == symBad:
			// A set with no code reads each bit as the length 0.
			i++
			continue
		case s < 16:
			lengths[i] = uint8(s)
			i++
			continue
		}
		extra, base := [3]uint{2, 3, 7}[s-16], [3]int{3, 3, 11}[s-16]
		if !c.need(extra) {
			return false
		}
		var l uint8
		if s == 16 {
			if i == 0 {
				return c.fail(badRepeat)
			}
			l = lengths[i-1]
		}
		n := base + int(c.take(extra))
		if i+n > nlen+ndist {
			return c.fail(badRepeat)
		}
		for range n {
			lengths[i] = l
			i++
		}
	}
	if lengths[256] == 0 {
		return c.fail(badNoEnd)
	}
	if !lit.init(lengths[:nlen], true) {
		return c.fail(badLiterals)
	}
	if !dist.init(lengths[nlen:nlen+ndist], true) {
		return c.fail(badDistances)
	}
	return c.codes(lit, dist)
}

// codes reads the symbols of a block to its end. It reports whether the
// next block follows.
func (c *checker) codes(lit, dist *code) bool {
	for {
		s := c.symbol(lit)
		switch {
		case s == symCut:
			return false
		case s < 256 && s >= 0:
			if c.out == c.limit {
				return false
			}
			c.out++
			continue
		case s == 256:
			return true
		case s == symBad || s > 285:
			return c.fail(badLiteral)
		}
		length, extra := lengthOf(s)
		if !c.need(extra) {
			return false
		}
		length += int(c.take(extra))
		s = c.symbol(dist)
		switch {
		case s == symCut:
			return false
		case s == symBad || s > 29:
			return c.fail(badDistance)
		}
		far, extra := s+1, uint(0)
		if s > 3 {
			extra = uint(s)/2 - 1
			far = (2+s&1)<<extra + 1
		}
		if !c.need(extra) {
			return false
		}
		far += int(c.take(extra))
		if c.out == c.limit {
			return false
		}
		if far > c.out {
			return c.fail(badTooFar)
		}
		n := min(length, c.limit-c.out)
		c.out += n
		if n < length {
			return false
		}
	}
}

// lengthOf returns the shortest match of symbol s, from 257 to 285, and how
// many extra bits follow it.
func lengthOf(s int) (int, uint) {
	switch s -= 257; {
	case s == 28:
		return 258, 0
	case s < 8:
		return s + 3, 0
	}
	extra := uint(s)/4 - 1
	return (4+s&3)<<extra + 3, extra
}
