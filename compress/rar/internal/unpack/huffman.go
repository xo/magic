// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/canonical.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74), and changes it: one table
// decodes the short codes.

package unpack

import "github.com/xo/magic/compress/rar/internal/codec"

const (
	// quickBits is the length of the longest code that one lookup decodes.
	quickBits = 10
	// maxSymbols is the size of the largest alphabet.
	maxSymbols = mainSize29
)

var (
	errOversubscribed = corrupt("a Huffman table is oversubscribed")
	errEmptyTable     = corrupt("a Huffman table is empty")
	errBadCode        = corrupt("a Huffman code is invalid")
	errRepeatLength   = corrupt("a table repeats a length before the first one")
)

// huffman decodes one canonical code of lengths 1 to 15. A code can be
// incomplete, and a prefix that it leaves out fails when it is read. The zero
// value is an empty table.
type huffman struct {
	symbols    [maxSymbols]uint16
	firstCode  [16]uint16
	firstIndex [16]uint16
	counts     [16]uint16
	full       bool // The table has a code.
	// quick holds symbol<<4 | length for each prefix of quickBits bits, and
	// 0 for a longer code or a prefix that starts none.
	quick [1 << quickBits]uint16
}

// set makes the table of lengths. If it fails, the old table stays.
func (h *huffman) set(lengths []byte) error {
	var counts [16]uint16
	for _, n := range lengths {
		counts[n&15]++
	}
	counts[0] = 0
	free := 1
	for _, n := range counts[1:] {
		if free = free<<1 - int(n); free < 0 {
			return errOversubscribed
		}
	}
	h.counts = counts
	var code, index uint16
	for n := 1; n < 16; n++ {
		code = (code + counts[n-1]) << 1
		h.firstCode[n] = code
		h.firstIndex[n] = index
		index += counts[n]
	}
	h.full = index > 0
	next := h.firstIndex
	for symbol, n := range lengths {
		if n != 0 {
			h.symbols[next[n&15]] = uint16(symbol)
			next[n&15]++
		}
	}
	// The codes of up to quickBits bits fill the prefixes from 0, in order.
	start := 0
	for n := 1; n <= quickBits; n++ {
		span := 1 << (quickBits - n)
		first := h.firstIndex[n]
		for _, symbol := range h.symbols[first : first+counts[n]] {
			entry := symbol<<4 | uint16(n)
			run := h.quick[start : start+span]
			for i := range run {
				run[i] = entry
			}
			start += span
		}
	}
	clear(h.quick[start:])
	return nil
}

// decode reads one symbol. If it fails, it reads nothing.
func (h *huffman) decode(b *bitReader) (int, error) {
	v := b.peek()
	symbol, n := h.lookup(v)
	if n == 0 || n > b.end-b.pos {
		return 0, h.fault(b.end - b.pos)
	}
	b.pos += n
	return symbol, nil
}

// decodeBitwise is decode, but the bits of a code that fails count as read.
// rars reads the small tables of RAR 2.0 bit by bit, and a run-on can start
// after a failure.
func (h *huffman) decodeBitwise(b *bitReader) (int, error) {
	symbol, err := h.decode(b)
	if err != nil && h.full {
		b.pos = min(b.pos+15, b.end)
	}
	return symbol, err
}

// lookup gives the symbol of the code that the bits of v start with, and its
// length, which is 0 if there is none.
func (h *huffman) lookup(v uint64) (symbol, length int) {
	if e := h.quick[v>>(64-quickBits)]; e != 0 {
		return int(e >> 4), int(e & 15)
	}
	return h.lookupLong(v)
}

func (h *huffman) lookupLong(v uint64) (symbol, length int) {
	peek := uint16(v >> 49)
	for n := quickBits + 1; n < 16; n++ {
		if off := peek>>(15-n) - h.firstCode[n]; off < h.counts[n] {
			return int(h.symbols[h.firstIndex[n]+off]), n
		}
	}
	return 0, 0
}

// fault gives the error of a lookup that failed with left bits of data.
func (h *huffman) fault(left int) error {
	switch {
	case !h.full:
		return errEmptyTable
	case left < 15:
		return codec.ErrTruncated
	}
	return errBadCode
}

// fill sets the next n lengths of a table to v, up to the end of the table,
// and gives the position after them.
func fill(levels []byte, pos, n int, v byte) int {
	end := min(pos+n, len(levels))
	for i := range levels[pos:end] {
		levels[pos+i] = v
	}
	return end
}
