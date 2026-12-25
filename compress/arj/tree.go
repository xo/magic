package arj

import (
	"errors"
	"fmt"
	"io"
)

// tree is a Huffman code, HuffTree of delharc. The codes of one length follow
// each other in the order of their values, and a shorter code comes before a
// longer one.
type tree struct {
	only   int                     // the one value of a code of no bits, or -1
	count  [maxCodeLen + 1]int     // the codes of each length
	values [numCommands + 2]uint16 // the values, in the order of their codes
}

// single makes t a code of no bits, which is always v.
func (t *tree) single(v int) {
	t.only = v
}

// build is build_tree: it makes the code from the length of each value. A
// length of 0 is a value with no code. The code must use every string of
// bits.
func (t *tree) build(lens []byte) error {
	t.only = -1
	t.count = [maxCodeLen + 1]int{}
	for _, n := range lens {
		t.count[n]++
	}
	t.count[0] = 0
	var next [maxCodeLen + 2]int
	free := 1
	for n := 1; n <= maxCodeLen; n++ {
		if free = free<<1 - t.count[n]; free < 0 {
			return fmt.Errorf("%w: a table with too many codes of %d bits", ErrCorrupt, n)
		}
		next[n+1] = next[n] + t.count[n]
	}
	if free != 0 {
		return fmt.Errorf("%w: a table with too few codes", ErrCorrupt)
	}
	for v, n := range lens {
		if n != 0 {
			t.values[next[n]] = uint16(v)
			next[n]++
		}
	}
	return nil
}

// read is read_entry: the value of the next code.
func (t *tree) read(b *bitReader) (int, error) {
	if t.only >= 0 {
		return t.only, nil
	}
	code, first, index := 0, 0, 0
	for n := 1; n <= maxCodeLen; n++ {
		v, err := b.read(1)
		if err != nil {
			return 0, err
		}
		code |= v
		if code-first < t.count[n] {
			return int(t.values[index+code-first]), nil
		}
		index += t.count[n]
		first = (first + t.count[n]) << 1
		code <<= 1
	}
	return 0, fmt.Errorf("%w: a code that the table does not hold", ErrCorrupt)
}

// bitReader reads bits, the high bit of each byte first.
type bitReader struct {
	r    io.ByteReader
	hold uint32
	n    int // the bits in hold
}

// read reads n bits, 0 to 16.
func (b *bitReader) read(n int) (int, error) {
	for b.n < n {
		c, err := b.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, fmt.Errorf("arj: reading the data: %w", err)
		}
		b.hold = b.hold<<8 | uint32(c)
		b.n += 8
	}
	b.n -= n
	return int(b.hold >> b.n & (1<<n - 1)), nil
}
