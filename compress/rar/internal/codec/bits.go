// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/codec/bit_reader.rs of the crate rars, at
// the commit that docs/upstream/upstreams.tsv names (D74).

package codec

import "encoding/binary"

// bitPad is the number of zero bytes that follow the data of a bitReader, so
// that a load near the end stays inside the slice.
const bitPad = 8

// bitReader reads the most significant bit first. Its slice holds bitPad zero
// bytes after the data. end is the number of bits of data.
type bitReader struct {
	data []byte
	pos  int
	end  int
}

// newBitReader reads n bytes of data, which bitPad zero bytes follow.
func newBitReader(padded []byte, n int) bitReader {
	return bitReader{data: padded, end: n * 8}
}

// peek gives the next 57 bits or more, in the high bits. The bits past the
// data are zero. It needs pos to be at most end.
func (b *bitReader) peek() uint64 {
	return binary.BigEndian.Uint64(b.data[b.pos>>3:]) << (b.pos & 7)
}

// bits reads n bits, from 0 to 57.
func (b *bitReader) bits(n int) (uint64, error) {
	if n > b.end-b.pos {
		return 0, ErrTruncated
	}
	v := b.peek() >> 1 >> (63 - n)
	b.pos += n
	return v, nil
}
