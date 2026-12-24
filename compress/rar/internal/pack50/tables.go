// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the tables of src/codec/rar50/encoder.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"math/bits"

	"github.com/xo/magic/compress/rar/internal/match"
)

// The sizes of the alphabets of a block. RAR 7 has more slots of distances.
const (
	mainSymbols   = 306
	distSymbols50 = 64
	distSymbols70 = 80
	alignSymbols  = 16
	lenSymbols    = 44
	levelSymbols  = 20
)

// The symbols of the main alphabet that are not literals. A match at a new
// distance is symNew and the slot of its length.
const (
	symFilter = 256
	symAgain  = 257
	symRepeat = 258
	symNew    = 262
)

// tables holds the lengths of the codes of a block. Two values are equal if
// their codes are.
type tables struct {
	main   [mainSymbols]uint8
	dist   [distSymbols70]uint8
	align  [alignSymbols]uint8
	length [lenSymbols]uint8
}

// distSymbols gives the number of slots of distances of a version.
func distSymbols(v7 bool) int {
	if v7 {
		return distSymbols70
	}
	return distSymbols50
}

// write writes the tables to w, in the way that takes fewer bits.
func (t *tables) write(w *match.BitWriter, v7 bool) {
	var flat [mainSymbols + distSymbols70 + alignSymbols + lenSymbols]uint8
	all := append(flat[:0], t.main[:]...)
	all = append(all, t.dist[:distSymbols(v7)]...)
	all = append(all, t.align[:]...)
	all = append(all, t.length[:]...)
	var store [len(flat)]match.LevelToken
	tokens := match.LevelTokens(store[:0], all, nil)
	lengths := levelLengths(tokens)
	var codeStore [levelSymbols]match.Code
	codes := match.Codes(codeStore[:0], lengths[:])
	writeLevelLengths(w, &lengths)
	for _, k := range tokens {
		w.WriteCode(codes[k.Symbol])
		if k.Bits != 0 {
			w.Write(uint64(k.Extra), uint(k.Bits))
		}
	}
}

// levelLengths gives the lengths of the codes that code the tables. A Huffman
// code can lose to a flat one, because a length of 15 takes eight bits to say.
// Either code uses the whole code space, as strict decoders need.
func levelLengths(tokens []match.LevelToken) [levelSymbols]uint8 {
	var freqs [levelSymbols]int
	for _, k := range tokens {
		freqs[k.Symbol]++
	}
	var flat [levelSymbols]uint8
	used := 0
	for s, n := range freqs {
		if n != 0 {
			flat[s] = 1
			used++
		}
	}
	match.FlatLengths(flat[:])
	if used <= 1 {
		return flat
	}
	var store [levelSymbols]uint8
	match.Lengths(store[:0], freqs[:], 15)
	if levelCost(&store, &freqs) < levelCost(&flat, &freqs) {
		return store
	}
	return flat
}

// levelCost gives the bits of the lengths that writeLevelLengths writes, and
// of the codes of the tokens.
func levelCost(lengths *[levelSymbols]uint8, freqs *[levelSymbols]int) int {
	n := 0
	for at := 0; at < levelSymbols; {
		if lengths[at] != 0 {
			n += 4
			if lengths[at] == 15 {
				n += 4
			}
			at++
			continue
		}
		run := zeroRun(lengths, at)
		at += run
		for run >= 3 {
			n += 8
			run -= min(run, 17)
		}
		n += run * 4
	}
	for s, v := range lengths {
		n += int(v) * freqs[s]
	}
	return n
}

// zeroRun gives how many lengths from at are zero.
func zeroRun(lengths *[levelSymbols]uint8, at int) int {
	run := 1
	for at+run < levelSymbols && lengths[at+run] == 0 {
		run++
	}
	return run
}

func writeLevelLengths(w *match.BitWriter, lengths *[levelSymbols]uint8) {
	for at := 0; at < levelSymbols; {
		v := lengths[at]
		if v != 0 {
			w.Write(uint64(v), 4)
			if v == 15 {
				w.Write(0, 4)
			}
			at++
			continue
		}
		run := zeroRun(lengths, at)
		at += run
		for run >= 3 {
			n := min(run, 17)
			w.Write(15, 4)
			w.Write(uint64(n-2), 4)
			run -= n
		}
		for ; run > 0; run-- {
			w.Write(0, 4)
		}
	}
}

// appendBlock appends a block with its header to dst. Every block has tables.
// n is the number of bits of payload, which is not empty.
func appendBlock(dst, payload []byte, n int, last bool) []byte {
	size := 1
	if len(payload) > 0xffff {
		size = 3
	} else if len(payload) > 0xff {
		size = 2
	}
	flags := byte((n-1)%8) | byte(size-1)<<3 | 0x80
	if last {
		flags |= 0x40
	}
	sum := 0x5a ^ flags
	head := [5]byte{flags}
	for i := range size {
		b := byte(len(payload) >> (8 * i))
		head[2+i] = b
		sum ^= b
	}
	head[1] = sum
	dst = append(dst, head[:2+size]...)
	return append(dst, payload...)
}

// lengthSlot gives the slot and the extra value of an encoded length, which is
// from 2 to 4096.
func lengthSlot(n int) (slot, extra int) {
	v := n - 2
	if v < 8 {
		return v, 0
	}
	width := bits.Len32(uint32(v)) - 3
	return (width+1)<<2 | v>>width&3, v & (1<<width - 1)
}

// lengthWidth gives the number of the extra bits of a slot of lengths.
func lengthWidth(slot int) int {
	if slot < 8 {
		return 0
	}
	return slot>>2 - 1
}

// distSlot gives the slot and the extra value of a distance, which is not 0.
func distSlot(d int) (slot, extra int) {
	v := uint64(d) - 1
	if v < 4 {
		return int(v), 0
	}
	width := bits.Len64(v) - 2
	return width<<1 + 2 + int(v>>width&1), int(v & (1<<width - 1))
}

// distWidth gives the number of the extra bits of a slot of distances.
func distWidth(slot int) int {
	if slot < 4 {
		return 0
	}
	return (slot - 2) >> 1
}

// lengthBonus gives how much shorter a match is coded because of its distance.
func lengthBonus(d int) int {
	switch {
	case d > 0x40000:
		return 3
	case d > 0x2000:
		return 2
	case d > 0x100:
		return 1
	}
	return 0
}
