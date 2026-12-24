// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/huffman.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package match

import (
	"math/bits"
	"slices"
)

// MaxCodeBits is the length of the longest code of RAR.
const MaxCodeBits = 15

// Lengths appends to dst the length of the code of each symbol, for a Huffman
// code of no more than maxBits bits. A symbol that is not used has length 0. A
// single symbol gets a code of one bit.
func Lengths(dst []uint8, freqs []int, maxBits uint8) []uint8 {
	first := len(dst)
	dst = append(dst, make([]uint8, len(freqs))...)
	lengths := dst[first:]

	// The leaves are in the order of their frequency, then of their symbol.
	var leafStore [512]uint64
	leaves := leafStore[:0]
	for s, f := range freqs {
		if f != 0 {
			leaves = append(leaves, uint64(f)<<16|uint64(s))
		}
	}
	if len(leaves) <= 1 {
		uniformLengths(lengths, freqs)
		return dst
	}
	slices.Sort(leaves)

	// The nodes that join two others come out in rising order, so a queue
	// holds them. A leaf goes before such a node of the same frequency, since
	// it is older.
	type node struct {
		freq   uint64
		parent int32
	}
	var nodeStore [1024]node
	nodes := nodeStore[:0]
	if n := 2*len(leaves) - 1; n > len(nodeStore) {
		nodes = make([]node, 0, n)
	}
	for _, v := range leaves {
		nodes = append(nodes, node{freq: v >> 16})
	}
	leaf, joined := 0, len(leaves)
	take := func() int {
		if leaf < len(leaves) && (joined == len(nodes) || nodes[leaf].freq <= nodes[joined].freq) {
			leaf++
			return leaf - 1
		}
		joined++
		return joined - 1
	}
	for range len(leaves) - 1 {
		a := take()
		b := take()
		nodes[a].parent, nodes[b].parent = int32(len(nodes)), int32(len(nodes))
		nodes = append(nodes, node{freq: nodes[a].freq + nodes[b].freq})
	}
	// Each parent comes after its children, so its depth is known first. The
	// depth takes the place of the parent.
	nodes[len(nodes)-1].parent = 0
	for i := len(nodes) - 2; i >= 0; i-- {
		nodes[i].parent = nodes[nodes[i].parent].parent + 1
	}
	over := false
	for i, v := range leaves {
		// rars keeps the low eight bits of a depth.
		n := uint8(nodes[i].parent)
		lengths[v&0xffff] = n
		over = over || n > maxBits
	}
	if over {
		limitLengths(lengths, freqs, maxBits)
	}
	return dst
}

// CompleteLengths is Lengths, but the codes use the whole code space if any
// symbol is used, as strict decoders of RAR 5 need. A single symbol gets a
// neighbor that nothing uses.
func CompleteLengths(dst []uint8, freqs []int, maxBits uint8) []uint8 {
	first := len(dst)
	dst = Lengths(dst, freqs, maxBits)
	if !isComplete(dst[first:]) {
		FlatLengths(dst[first:])
	}
	return dst
}

func isComplete(lengths []uint8) bool {
	longest := slices.Max(lengths)
	if longest == 0 {
		return true
	}
	sum := uint64(0)
	for _, n := range lengths {
		if n != 0 {
			sum += 1 << (longest - n)
		}
	}
	return sum == 1<<longest
}

// FlatLengths gives each symbol whose length is not 0 a code of about the same
// length, so that the codes use the whole code space. One symbol at least must
// have a length, and there must be room for two.
func FlatLengths(lengths []uint8) {
	n, last := 0, 0
	for s, v := range lengths {
		if v != 0 {
			n++
			last = s
		}
	}
	if n == 1 {
		lengths[last] = 1
		if last == 0 {
			lengths[1] = 1
		} else {
			lengths[0] = 1
		}
		return
	}
	k := bits.Len(uint(n - 1))
	short := 1<<k - n
	i := 0
	for s, v := range lengths {
		if v == 0 {
			continue
		}
		if i < short {
			lengths[s] = uint8(k - 1)
		} else {
			lengths[s] = uint8(k)
		}
		i++
	}
}

func uniformLengths(lengths []uint8, freqs []int) {
	used := 0
	for _, f := range freqs {
		if f != 0 {
			used++
		}
	}
	n := SymbolBits(used)
	for s, f := range freqs {
		lengths[s] = 0
		if f != 0 {
			lengths[s] = n
		}
	}
}

// SymbolBits gives the bits that tell count symbols apart, which is at least 1.
func SymbolBits(count int) uint8 {
	if count <= 1 {
		return 1
	}
	return uint8(bits.Len(uint(count - 1)))
}

// limitLengths brings every length down to maxBits. It cuts the codes that are
// too long, pays for that with the symbols that cost least, and gives what is
// left to the most frequent ones.
func limitLengths(lengths []uint8, freqs []int, maxBits uint8) {
	target := uint64(1) << maxBits
	used, sum := uint64(0), uint64(0)
	for _, n := range lengths {
		if n != 0 {
			used++
			sum += 1 << (maxBits - min(n, maxBits))
		}
	}
	if used > target {
		uniformLengths(lengths, freqs)
		return
	}
	for s, n := range lengths {
		lengths[s] = min(n, maxBits)
	}
	for sum > target {
		// The lowest frequency, then the greatest length, then the first.
		best := -1
		for s, n := range lengths {
			if n != 0 && n < maxBits && (best < 0 || freqs[s] < freqs[best] ||
				freqs[s] == freqs[best] && n > lengths[best]) {
				best = s
			}
		}
		lengths[best]++
		sum -= 1 << (maxBits - lengths[best])
	}
	for {
		// The highest frequency, then the greatest length, then the last.
		best := -1
		for s, n := range lengths {
			if n > 1 && sum+1<<(maxBits-n) <= target && (best < 0 || freqs[s] > freqs[best] ||
				freqs[s] == freqs[best] && n >= lengths[best]) {
				best = s
			}
		}
		if best < 0 {
			return
		}
		sum += 1 << (maxBits - lengths[best])
		lengths[best]--
	}
}

// Code is the code of a symbol, and its length in bits, which is 0 for a
// symbol without a code.
type Code struct {
	Bits uint16
	Len  uint8
}

// Codes appends to dst the code of each symbol. The lengths are at most
// MaxCodeBits, and must not ask for more codes than there are, which
// CheckLengths tells.
func Codes(dst []Code, lengths []uint8) []Code {
	counts := LengthCounts(lengths)
	var next [MaxCodeBits + 1]uint16
	code := uint16(0)
	for n := 1; n <= MaxCodeBits; n++ {
		code = (code + counts[n-1]) << 1
		next[n] = code
	}
	for _, n := range lengths {
		if n == 0 {
			dst = append(dst, Code{})
			continue
		}
		dst = append(dst, Code{Bits: next[n], Len: n})
		next[n]++
	}
	return dst
}

// LengthCounts gives how many symbols have a code of each length. Index 0 is
// always 0.
func LengthCounts(lengths []uint8) (counts [MaxCodeBits + 1]uint16) {
	for _, n := range lengths {
		counts[n]++
	}
	counts[0] = 0
	return counts
}

// CheckLengths tells whether there are enough codes for the lengths.
func CheckLengths(lengths []uint8) bool {
	counts := LengthCounts(lengths)
	left := 1
	for _, c := range counts[1:] {
		if left = left*2 - int(c); left < 0 {
			return false
		}
	}
	return true
}

// LevelToken is a symbol of the alphabet that codes the lengths of a table in
// RAR 2.9 and RAR 5, with the bits that follow it.
type LevelToken struct {
	Symbol uint8
	Bits   uint8 // The number of bits that follow.
	Extra  uint8 // The value of these bits.
}

// LevelTokens appends to dst the tokens that code a table of lengths. If base
// is not nil, it is the table that the reader holds, and symbols 0 to 15 are
// differences from it.
func LevelTokens(dst []LevelToken, lengths, base []uint8) []LevelToken {
	plain := func(at int, v uint8) LevelToken {
		if base != nil {
			v = (v - base[at]) & 15
		}
		return LevelToken{Symbol: v}
	}
	previous := -1
	for at := 0; at < len(lengths); {
		v := lengths[at]
		run := 1
		for at+run < len(lengths) && lengths[at+run] == v {
			run++
		}
		switch {
		case v == 0:
			end := at + run
			dst, run = levelRuns(dst, run, 18)
			for ; run > 0; run-- {
				dst = append(dst, plain(end-run, 0))
			}
			previous = 0
			at = end
		case previous == int(v) && run >= 3:
			// A rest of one or two is not possible here.
			dst, _ = levelRuns(dst, run, 16)
			at += run
		default:
			dst = append(dst, plain(at, v))
			previous = int(v)
			at++
		}
	}
	return dst
}

// levelRuns appends the tokens of a run. symbol is the one for a short run,
// and the next one is for a long run. It gives the rest, which is below 3.
func levelRuns(dst []LevelToken, run int, symbol uint8) ([]LevelToken, int) {
	for run >= 11 {
		n := min(run, 138)
		if run-n == 1 || run-n == 2 {
			n -= 3
		}
		dst = append(dst, LevelToken{Symbol: symbol + 1, Bits: 7, Extra: uint8(n - 11)})
		run -= n
	}
	if run >= 3 {
		dst = append(dst, LevelToken{Symbol: symbol, Bits: 3, Extra: uint8(run - 3)})
		run = 0
	}
	return dst, run
}
