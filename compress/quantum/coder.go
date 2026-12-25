package quantum

import "math/bits"

// coder is the arithmetic decoder. low and high are the ends of its range,
// and code is the part of the stream that it compares with them.
type coder struct {
	low, high, code uint32 // 16 bits each

	src []byte
	p   int    // the next byte of src
	acc uint64 // the bits that are read and not used, at the low end
	n   uint   // the number of bits in acc

	// ahead is the number of bits that a decoder that takes words of 2
	// bytes, as cabextract does, has taken past the bits that are used. It
	// takes a word when it has too few bits, and also before the extra
	// bits of a match when it has 16 bits or fewer.
	ahead uint
}

// start starts a frame at the start of src.
func (c *coder) start(src []byte) {
	*c = coder{high: 0xFFFF, src: src, ahead: c.ahead}
	c.code = c.bits(16)
}

// extra reads the k extra bits of a match.
func (c *coder) extra(k uint) uint32 {
	for left := k; left > 0; {
		if c.ahead <= 16 {
			c.ahead += 16
		}
		n := min(left, c.ahead)
		c.ahead -= n
		left -= n
	}
	return c.take(k)
}

// bits reads k bits of the arithmetic coder.
func (c *coder) bits(k uint) uint32 {
	for c.ahead < k {
		c.ahead += 16
	}
	c.ahead -= k
	return c.take(k)
}

// align ends a frame at the end of its last byte.
func (c *coder) align() { c.ahead &^= 7 }

// take takes k bits, from the highest bit of each byte. Past the end of the
// source it gives zeros, and short then tells that the frame is too short.
func (c *coder) take(k uint) uint32 {
	for c.n < k {
		var b byte
		if c.p < len(c.src) {
			b = c.src[c.p]
		}
		c.p++
		c.acc = c.acc<<8 | uint64(b)
		c.n += 8
	}
	c.n -= k
	return uint32(c.acc>>c.n) & (1<<k - 1)
}

// short reports whether the coder read past the end of its source.
func (c *coder) short() bool { return c.p > len(c.src) }

// symbol reads a symbol of the model m, and updates the model.
func (c *coder) symbol(m *model) uint8 {
	total := uint32(m.cum[0])
	size := c.high - c.low + 1
	freq := ((c.code-c.low+1)*total - 1) / size
	i := 0
	for uint32(m.cum[i+1]) > freq {
		i++
	}
	sym := m.sym[i]
	c.narrow(uint32(m.cum[i+1]), uint32(m.cum[i]), total)
	m.update(i)
	return sym
}

// narrow narrows the range to the part from lo to hi of total, and reads the
// bits that both ends of the range then share.
func (c *coder) narrow(lo, hi, total uint32) {
	size := c.high - c.low + 1
	c.high = c.low + hi*size/total - 1
	c.low += lo * size / total
	if k := uint(bits.LeadingZeros16(uint16(c.low ^ c.high))); k > 0 {
		c.low = c.low << k & 0xFFFF
		c.high = (c.high<<k | (1<<k - 1)) & 0xFFFF
		c.code = (c.code<<k | c.bits(k)) & 0xFFFF
	}
	// The ends differ in their first bit. While low is 01.. and high is
	// 10.., the second bit goes.
	for c.low&0x4000 != 0 && c.high&0x4000 == 0 {
		c.low = (c.low & 0x3FFF) << 1
		c.high = (c.high|0x4000)<<1&0xFFFF | 1
		c.code = ((c.code^0x4000)<<1 | c.bits(1)) & 0xFFFF
	}
}
