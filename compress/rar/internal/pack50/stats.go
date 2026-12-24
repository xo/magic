// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/filter_stats.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"encoding/binary"
	"math/bits"

	"github.com/xo/magic/compress/rar/internal/match"
)

// operandBits gives the size of the tables of operandGain.
const operandBits = 12

// gains tells how many more operands of x86 code repeat an earlier one after
// the filter, for the calls and for the jumps, and how many operands there are.
type gains struct {
	calls, jumps, opcodes int
}

// operandGain gives what the E8E9 filter does to the operands of data, which
// starts at offset in its member. Calls of one function from many places have
// the same operand after the filter, and other bytes gain nothing.
func operandGain(data []byte, offset int64) (g gains) {
	if len(data) <= 4 {
		return g
	}
	var relative, absolute [1 << operandBits]uint32
	for i := range relative {
		relative[i], absolute[i] = 1<<32-1, 1<<32-1
	}
	for at := nextOpcode(data, 0); at >= 0; at = nextOpcode(data, at+5) {
		operand := binary.LittleEndian.Uint32(data[at+1:])
		target := operand
		if operand+x86Size < 2*x86Size {
			target += uint32(offset + int64(at) + 1)
		}
		a := &relative[match.Mix(operand, operandBits)]
		b := &absolute[match.Mix(target, operandBits)]
		change := 0
		if *a == operand {
			change--
		}
		if *b == target {
			change++
		}
		*a, *b = operand, target
		if data[at] == 0xe8 {
			g.calls += change
		} else {
			g.jumps += change
		}
		g.opcodes++
	}
	return g
}

// nextOpcode gives the first x86 call or jump of data from at that has an
// operand, or -1.
func nextOpcode(data []byte, at int) int {
	for ; at < len(data)-4; at++ {
		if data[at]&0xfe == 0xe8 {
			return at
		}
	}
	return -1
}

// costBits is the most bits of the table of guessBits.
const costBits = 14

// guessBits gives about how many bits a coder needs for data. It takes the
// first match at each position, and prices the literals at their entropy.
func (s *search) guessBits(data []byte) uint64 {
	n := uint(8)
	if len(data) > 256 {
		n = min(uint(bits.Len(uint(len(data)-1))), costBits)
	}
	heads := s.heads[:1<<n]
	clear(heads)
	var literals [256]uint32
	count, spent := uint64(0), uint64(0)
	last, pos := 0, 0
	for pos+4 <= len(data) {
		word := binary.LittleEndian.Uint32(data[pos:])
		h := &heads[match.Mix(word, n)]
		// The table counts the positions from one.
		d := pos + 1 - int(*h)
		empty := *h == 0
		*h = uint32(pos + 1)
		if !empty && binary.LittleEndian.Uint32(data[pos-d:]) == word {
			if d == last {
				spent += 8
			} else {
				spent += 12 + uint64(bits.Len(uint(d)))
			}
			last = d
			pos += 4 + match.Length(data, pos+4, d, len(data)-pos-4)
			continue
		}
		literals[data[pos]]++
		count++
		pos++
	}
	for _, b := range data[pos:] {
		literals[b]++
		count++
	}
	return spent + entropyBits(&literals, count)
}

// entropyBits gives the bits of total symbols at the entropy of counts.
func entropyBits(counts *[256]uint32, total uint64) uint64 {
	spent := uint64(0)
	for _, c := range counts {
		if c > 1 {
			spent += uint64(c) * fixedLog2(uint64(c))
		}
	}
	return (total*fixedLog2(max(total, 1)) - spent) >> logBits
}

const (
	// logBits is the number of the bits of the fraction of a fixedLog2.
	logBits = 24
	// logIndex is the number of the bits that pick an entry of logTable.
	logIndex = 6
)

// logTable holds log2(1 + i/64).
var logTable = func() (t [1<<logIndex + 1]uint32) {
	for i := range 1 << logIndex {
		v := uint64(1)<<31 + uint64(i)<<(31-logIndex)
		for range logBits {
			v = v * v >> 31
			over := v >> 32
			v >>= over
			t[i] = t[i]<<1 | uint32(over)
		}
	}
	t[1<<logIndex] = 1 << logBits
	return t
}()

// fixedLog2 gives the logarithm of v, which is not 0, without floats, so that
// the choice of a filter is the same on each machine.
func fixedLog2(v uint64) uint64 {
	whole := bits.Len64(v) - 1
	rest := v << (63 - whole) << 1
	i := rest >> (64 - logIndex)
	between := rest << logIndex >> 32
	low := uint64(logTable[i])
	step := uint64(logTable[i+1]) - low
	return uint64(whole)<<logBits + low + step*between>>32
}
