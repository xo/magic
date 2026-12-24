// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/codec/huffman.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package codec

import "slices"

// quickBits is the length of the longest code that one lookup decodes.
const quickBits = 10

var errOversubscribed = corrupt("a Huffman table is oversubscribed")

// huffman decodes one canonical code of lengths 1 to 15. A code can be
// incomplete, and a prefix that it leaves out fails when it is read.
type huffman struct {
	symbols    []uint16
	firstCode  [16]uint16
	firstIndex [16]uint16
	counts     [16]uint16
	// quick holds symbol<<4 | length for each prefix of quickBits bits, and
	// 0 for a longer code or a prefix that starts none.
	quick [1 << quickBits]uint16
}

// countLengths counts the codes of each length. It refuses lengths that no
// prefix code can have.
func countLengths(lengths []byte) ([16]uint16, error) {
	var counts [16]uint16
	for _, n := range lengths {
		counts[n&15]++
	}
	counts[0] = 0
	free := 1
	for _, n := range counts[1:] {
		if free = free<<1 - int(n); free < 0 {
			return counts, errOversubscribed
		}
	}
	return counts, nil
}

// set makes the table of lengths, whose counts countLengths gave.
func (h *huffman) set(lengths []byte, counts [16]uint16) {
	h.counts = counts
	var code, index uint16
	for n := 1; n < 16; n++ {
		code = (code + counts[n-1]) << 1
		h.firstCode[n] = code
		h.firstIndex[n] = index
		index += counts[n]
	}
	h.symbols = slices.Grow(h.symbols[:0], int(index))[:index]
	next := h.firstIndex
	for symbol, n := range lengths {
		if n != 0 {
			h.symbols[next[n]] = uint16(symbol)
			next[n]++
		}
	}
	// The codes of up to quickBits bits fill the prefixes from 0, in order.
	start := 0
	for n := 1; n <= quickBits; n++ {
		span := 1 << (quickBits - n)
		first := h.firstIndex[n]
		for _, symbol := range h.symbols[first : first+counts[n]] {
			entry := symbol<<4 | uint16(n)
			for i := range h.quick[start : start+span] {
				h.quick[start+i] = entry
			}
			start += span
		}
	}
	clear(h.quick[start:])
}

// decode reads one symbol.
func (h *huffman) decode(b *bitReader) (int, error) {
	v := b.peek()
	if e := h.quick[v>>(64-quickBits)]; e != 0 {
		if n := int(e & 15); n <= b.end-b.pos {
			b.pos += n
			return int(e >> 4), nil
		}
		return 0, ErrTruncated
	}
	return h.decodeLong(b, uint16(v>>49))
}

var (
	errEmptyTable = corrupt("a Huffman table is empty")
	errBadCode    = corrupt("a Huffman code is invalid")
)

// decodeLong reads a symbol whose code is longer than quickBits, from the
// next 15 bits.
func (h *huffman) decodeLong(b *bitReader, peek uint16) (int, error) {
	if len(h.symbols) == 0 {
		return 0, errEmptyTable
	}
	left := b.end - b.pos
	for n := quickBits + 1; n < 16; n++ {
		if off := peek>>(15-n) - h.firstCode[n]; off < h.counts[n] {
			if n > left {
				return 0, ErrTruncated
			}
			b.pos += n
			return int(h.symbols[h.firstIndex[n]+off]), nil
		}
	}
	if left < 15 {
		return 0, ErrTruncated
	}
	return 0, errBadCode
}
