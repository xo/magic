// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/bit_reader.rs and src/codec/packed_window.rs of
// the crate rars, at the commit that docs/upstream/upstreams.tsv names (D74),
// and changes them: one reader does the work of both.

package unpack

import (
	"encoding/binary"
	"errors"
	"io"
	"math"

	"github.com/xo/magic/compress/rar/internal/codec"
)

// The packed data of a member is read through a window. The positions where it
// refills show in the output of a stream that goes on after a long run of
// zeros, so the sizes are those of rars.
const (
	packedWindow = 1 << 20
	// packedLow is more than one step of any decoder reads. The record of a
	// filter is at most 64 KiB.
	packedLow = 128 << 10
	// packedStep is the size that the window starts with.
	packedStep = 32 << 10
	// bitPad is the number of zero bytes that follow the data, so that a load
	// near the end stays inside the slice.
	bitPad = 8
	// drained is a position that no reader reaches.
	drained = math.MaxInt
)

// bitReader reads the most significant bit first.
type bitReader struct {
	src      io.Reader
	data     []byte // The bytes of the window, and at least bitPad zeros.
	pos      int    // In bits.
	end      int    // The end of the data, in bits.
	refillAt int    // Where to refill, or drained if src has no more bytes.
}

// reset starts to read src.
func (b *bitReader) reset(src io.Reader) {
	b.src, b.pos, b.end, b.refillAt = src, 0, 0, 0
}

// setBytes reads only the bytes of p.
func (b *bitReader) setBytes(p []byte) {
	b.data = append(append(b.data[:0], p...), make([]byte, bitPad)...)
	b.src, b.pos, b.end, b.refillAt = nil, 0, len(p)*8, drained
}

// topUp makes sure that the bits of one step are in the window, if src has
// them.
func (b *bitReader) topUp() error {
	if b.pos < b.refillAt {
		return nil
	}
	return b.refill()
}

func (b *bitReader) refill() error {
	used := b.pos >> 3
	n := copy(b.data, b.data[used:b.end>>3])
	b.pos -= used << 3
	b.refillAt = (packedWindow - packedLow) * 8
	var err error
	empty := 0
	for n < packedWindow && err == nil {
		if len(b.data) < n+packedStep/2+bitPad {
			data := make([]byte, min(max(2*n, packedStep), packedWindow)+bitPad)
			copy(data, b.data[:n])
			b.data = data
		}
		var k int
		k, err = b.src.Read(b.data[n:min(len(b.data)-bitPad, packedWindow)])
		n += k
		if empty++; k > 0 {
			empty = 0
		} else if empty == 100 {
			err = io.ErrNoProgress
		}
	}
	b.end = n << 3
	clear(b.data[n : n+bitPad])
	if errors.Is(err, io.EOF) {
		b.refillAt = drained
		return nil
	}
	return err
}

// peek gives the next 57 bits or more, in the high bits. The bits past the
// data are zero. It needs pos to be at most end.
func (b *bitReader) peek() uint64 {
	return binary.BigEndian.Uint64(b.data[b.pos>>3:]) << (b.pos & 7)
}

// bits reads n bits, from 0 to 32.
func (b *bitReader) bits(n int) (uint32, error) {
	if n > b.end-b.pos {
		return 0, codec.ErrTruncated
	}
	v := uint32(b.peek() >> 1 >> (63 - n))
	b.pos += n
	return v, nil
}

// ReadByte reads 8 bits.
func (b *bitReader) ReadByte() (byte, error) {
	v, err := b.bits(8)
	return byte(v), err
}

// number reads a number of the records of the RARVM.
func (b *bitReader) number() (uint32, error) {
	kind, err := b.bits(2)
	if err != nil {
		return 0, err
	}
	switch kind {
	case 0:
		return b.bits(4)
	case 1:
		high, err := b.bits(8)
		if err != nil || high >= 16 {
			return high, err
		}
		low, err := b.bits(4)
		return 0xffffff00 | high<<4 | low, err
	case 2:
		return b.bits(16)
	}
	return b.bits(32)
}

// bytes reads n bytes that need not start on a byte.
func (b *bitReader) bytes(n int) ([]byte, error) {
	if n > (b.end-b.pos)/8 {
		return nil, codec.ErrTruncated
	}
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(b.peek() >> 56)
		b.pos += 8
	}
	return p, nil
}

// align goes to the start of the next byte.
func (b *bitReader) align() {
	b.pos = (b.pos + 7) &^ 7
}

// pastEnd tells whether a step has read zeros past the end of the data.
func (b *bitReader) pastEnd() bool {
	return b.refillAt == drained && b.pos > b.end
}

// endsInZeros tells whether the data holds from the bit at on only the zero
// bits that pad its last byte.
func (b *bitReader) endsInZeros(at int) bool {
	left := b.end - at
	return left <= 0 || left < 8 && b.data[b.end>>3-1]<<(8-left) == 0
}
