// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the tokens of src/codec/rar50/encoder.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package pack50

import "github.com/xo/magic/compress/rar/internal/match"

// maxMatch is the length of the longest match that the encoder writes.
const maxMatch = 4096

// token is a literal, or a match with a length and a distance. The distance of
// a literal is 0.
type token uint64

const tokenLengthBits = 13

func literal(b byte) token {
	return token(b)
}

func matchToken(length, dist int) token {
	return token(uint64(dist)<<tokenLengthBits | uint64(length))
}

func (t token) length() int {
	return int(t & (1<<tokenLengthBits - 1))
}

// recent holds what the reader of a block remembers: the last four distances,
// the newest first, and the last length. Each block starts with none.
type recent struct {
	reps [4]uint32
	last uint32
}

// slot gives the place of a distance that is not 0, or -1.
func (r *recent) slot(d uint32) int {
	switch d {
	case r.reps[0]:
		return 0
	case r.reps[1]:
		return 1
	case r.reps[2]:
		return 2
	case r.reps[3]:
		return 3
	}
	return -1
}

// remember notes a match.
func (r *recent) remember(length, d uint32) {
	r.last = length
	switch d {
	case r.reps[0]:
		return
	case r.reps[1]:
	case r.reps[2]:
		r.reps[2] = r.reps[1]
	default:
		r.reps[3] = r.reps[2]
		r.reps[2] = r.reps[1]
	}
	r.reps[1] = r.reps[0]
	r.reps[0] = d
}

// record is a filter as a block opens with it. offset counts from the start of
// the block.
type record struct {
	offset, length int
	kind           Kind
	channels       int
}

// write writes the filter after its symbol.
func (r *record) write(w *match.BitWriter) {
	writeNumber(w, uint32(r.offset))
	writeNumber(w, uint32(r.length))
	switch r.kind {
	case Delta:
		w.Write(0, 3)
		w.Write(uint64(r.channels-1), 5)
	case E8:
		w.Write(1, 3)
	case E8E9:
		w.Write(2, 3)
	case ARM:
		w.Write(3, 3)
	}
}

func writeNumber(w *match.BitWriter, v uint32) {
	n := 1
	for n < 4 && v>>(8*n) != 0 {
		n++
	}
	w.Write(uint64(n-1), 2)
	for i := range n {
		w.Write(uint64(v>>(8*i)&0xff), 8)
	}
}

// measure gives the best codes of a block of tokens, and the bits of the block
// without its tables.
func measure(tokens []token, records []record, v7 bool) (t tables, n int) {
	var (
		main  [mainSymbols]int
		dist  [distSymbols70]int
		align [alignSymbols]int
		lens  [lenSymbols]int
	)
	main[symFilter] = len(records)
	for i := range records {
		var w match.BitWriter
		records[i].write(&w)
		n += w.BitLen()
	}
	var r recent
	for _, k := range tokens {
		d := uint32(k >> tokenLengthBits)
		if d == 0 {
			main[byte(k)]++
			continue
		}
		length := k.length()
		if d == r.reps[0] && uint32(length) == r.last {
			main[symAgain]++
			continue
		}
		if at := r.slot(d); at >= 0 {
			slot, _ := lengthSlot(length)
			main[symRepeat+at]++
			lens[slot]++
			n += lengthWidth(slot)
		} else {
			slot, _ := lengthSlot(length - lengthBonus(int(d)))
			main[symNew+slot]++
			n += lengthWidth(slot)
			slot, extra := distSlot(int(d))
			dist[slot]++
			width := distWidth(slot)
			if width >= 4 {
				align[extra&15]++
				width -= 4
			}
			n += width
		}
		r.remember(uint32(length), d)
	}
	n += complete(t.main[:], main[:])
	n += complete(t.dist[:distSymbols(v7)], dist[:distSymbols(v7)])
	n += complete(t.align[:], align[:])
	n += complete(t.length[:], lens[:])
	return t, n
}

// complete puts the lengths of the best code for freqs in lengths, and gives
// the bits that the symbols take.
func complete(lengths []uint8, freqs []int) int {
	match.CompleteLengths(lengths[:0], freqs, match.MaxCodeBits)
	n := 0
	for s, f := range freqs {
		n += f * int(lengths[s])
	}
	return n
}

// tableBits gives the bits of the tables of a block.
func (t *tables) tableBits(v7 bool) int {
	var store [2048]byte
	w := match.NewBitWriter(store[:0])
	t.write(w, v7)
	return w.BitLen()
}

// appendTokens codes the filters and then the tokens as one block, and appends
// it to dst.
func (c *coder) appendTokens(dst []byte, tokens []token, records []record, last bool) []byte {
	t, _ := measure(tokens, records, c.v7)
	w := match.NewBitWriter(c.payload[:0])
	t.write(w, c.v7)
	var (
		mainStore  [mainSymbols]match.Code
		distStore  [distSymbols70]match.Code
		alignStore [alignSymbols]match.Code
		lenStore   [lenSymbols]match.Code
	)
	match.Codes(mainStore[:0], t.main[:])
	match.Codes(distStore[:0], t.dist[:])
	match.Codes(alignStore[:0], t.align[:])
	match.Codes(lenStore[:0], t.length[:])
	for i := range records {
		w.WriteCode(mainStore[symFilter])
		records[i].write(w)
	}
	var r recent
	for _, k := range tokens {
		d := uint32(k >> tokenLengthBits)
		if d == 0 {
			w.WriteCode(mainStore[byte(k)])
			continue
		}
		length := k.length()
		if d == r.reps[0] && uint32(length) == r.last {
			w.WriteCode(mainStore[symAgain])
			continue
		}
		if at := r.slot(d); at >= 0 {
			slot, extra := lengthSlot(length)
			w.WriteCode(mainStore[symRepeat+at])
			w.WriteCode(lenStore[slot])
			w.Write(uint64(extra), uint(lengthWidth(slot)))
		} else {
			slot, extra := lengthSlot(length - lengthBonus(int(d)))
			w.WriteCode(mainStore[symNew+slot])
			w.Write(uint64(extra), uint(lengthWidth(slot)))
			slot, extra = distSlot(int(d))
			w.WriteCode(distStore[slot])
			width := uint(distWidth(slot))
			if width >= 4 {
				w.Write(uint64(extra>>4), width-4)
				w.WriteCode(alignStore[extra&15])
			} else {
				w.Write(uint64(extra), width)
			}
		}
		r.remember(uint32(length), d)
	}
	n := w.BitLen()
	c.payload = w.Finish()
	return appendBlock(dst, c.payload, n, last)
}
