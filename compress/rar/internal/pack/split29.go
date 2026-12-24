// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar29/block_split.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: a mark keeps its counts by value.

package pack

import (
	"math/bits"
	"sync"

	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// unit29 is how finely the cuts are placed.
	unit29 = 4 << 10
	// framing29 is what a block costs besides its table and its symbols: two
	// bits in front, the end, and half a byte of padding.
	framing29 = 8
)

// mark29 is a place where a block can be cut.
type mark29 struct {
	token int
	pos   int
	state state29
	freqs [tableCount29]int
}

// splitBlock29 cuts a block into the pieces that cost the least.
func splitBlock29(start int, whole piece29) []piece29 {
	end := whole.end
	if end-start < 2*unit29 {
		return []piece29{whole}
	}
	var state state29
	var running counts29
	marks := make([]mark29, 1, (end-start)/unit29+2)
	marks[0] = mark29{pos: start}
	pos, next := start, start+unit29
	for i, t := range whole.tokens {
		if pos >= next {
			marks = append(marks, mark29{i, pos, state, running.freqs})
			next = start + ((pos-start)/unit29+1)*unit29
		}
		if t.offset == 0 {
			running.freqs[t.length]++
			pos++
			continue
		}
		length, offset := int(t.length), int(t.offset)
		running.addMatch(state.code(length, offset))
		state.remember(length, offset)
		pos += length
	}
	units := len(marks)
	marks = append(marks, mark29{len(whole.tokens), end, state, running.freqs})

	var used [len(alphabets29) - 1][]int
	for i := range used {
		for s := alphabets29[i]; s < alphabets29[i+1]; s++ {
			if s == 256 || running.freqs[s] != 0 {
				used[i] = append(used[i], s)
			}
		}
	}
	// cheapest is for the units before each mark, and from is where the last
	// block of that way starts.
	cheapest := make([]float64, units+1)
	from := make([]int, units+1)
	for last := 1; last <= units; last++ {
		for first := range last {
			n := cheapest[first] + estimate29(&used, &marks[first].freqs, &marks[last].freqs)
			if first == 0 || n < cheapest[last] {
				cheapest[last], from[last] = n, first
			}
		}
	}
	if from[units] == 0 {
		return []piece29{whole}
	}
	count, sum := 0, 0
	for at := units; at != 0; at = from[at] {
		sum += priceSplit29(&marks[from[at]].freqs, &marks[at].freqs)
		count++
	}
	if sum >= priceSplit29(&marks[0].freqs, &marks[units].freqs) {
		return []piece29{whole}
	}
	pieces := make([]piece29, count)
	for at := units; at != 0; at = from[at] {
		a, b := &marks[from[at]], &marks[at]
		counts := new(counts29)
		for s := range counts.freqs {
			counts.freqs[s] = b.freqs[s] - a.freqs[s]
		}
		count--
		pieces[count] = piece29{end: b.pos, state: a.state, tokens: whole.tokens[a.token:b.token], counts: counts}
	}
	return pieces
}

// estimate29 is near what the block between two marks costs. It takes the
// entropy of each alphabet, and code lengths by the counts.
func estimate29(used *[len(alphabets29) - 1][]int, before, after *[tableCount29]int) float64 {
	var table table29
	symbols := 0.0
	for _, alphabet := range used {
		total, sum := 0, 0.0
		for _, s := range alphabet {
			f := after[s] - before[s]
			if s == 256 {
				f++
			}
			if f != 0 {
				total += f
				sum += information29(f)
			}
		}
		if total == 0 {
			continue
		}
		symbols += information29(total) - sum
		top := bits.Len(uint(total))
		for _, s := range alphabet {
			f := after[s] - before[s]
			if s == 256 {
				f++
			}
			if f != 0 {
				table[s] = uint8(min(max(top-bits.Len(uint(f)), 1), 15))
			}
		}
	}
	return float64(4*levelCount29+levelBits29(&table)+framing29) + symbols
}

var informationTable29 = sync.OnceValue(func() *[4096]float64 {
	t := new([4096]float64)
	for n := 1; n < len(t); n++ {
		t[n] = float64(n) * match.Log2(float64(n))
	}
	return t
})

// information29 gives n times its binary logarithm.
func information29(n int) float64 {
	if t := informationTable29(); n < len(t) {
		return t[n]
	}
	// The conversion keeps a compiler from fusing the operations.
	return float64(float64(n) * match.Log2(float64(n)))
}

// priceSplit29 is what the block between two marks costs, without the bits
// that follow its symbols. Those do not depend on the cuts.
func priceSplit29(before, after *[tableCount29]int) int {
	var freqs [tableCount29]int
	for s := range freqs {
		freqs[s] = after[s] - before[s]
	}
	freqs[256]++
	table := tableFor29(&freqs)
	sum := 0
	for s, f := range freqs {
		sum += f * int(table[s])
	}
	return 4*levelCount29 + levelBits29(&table) + framing29 + sum
}
