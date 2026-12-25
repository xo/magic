package tiano

import (
	"encoding/binary"
	"slices"
)

// token is a literal, when length is 0, or a match of length bytes that
// starts offset bytes back.
type token struct {
	lit            byte
	length, offset int
}

// bitWriter writes bits, from the highest bit of each byte.
type bitWriter struct {
	b    []byte
	free int // the free bits of the last byte
}

func (w *bitWriter) bits(v uint32, n int) {
	for n > 0 {
		if w.free == 0 {
			w.b = append(w.b, 0)
			w.free = 8
		}
		w.free--
		n--
		w.b[len(w.b)-1] |= byte(v>>n&1) << w.free
	}
}

// code is a set of Huffman codes.
type code struct {
	lens []int
	bits []uint32
	only int // the only symbol of the set, or -1
}

// newCode makes the codes for the symbols, which occur count times.
func newCode(count []int) code {
	c := code{lens: make([]int, len(count)), bits: make([]uint32, len(count)), only: -1}
	used := 0
	for s, n := range count {
		if n > 0 {
			used++
			c.only = s
		}
	}
	if used < 2 {
		c.only = max(c.only, 0)
		return c
	}
	c.only = -1
	for weights := slices.Clone(count); ; {
		if c.assign(weights) <= 16 {
			break
		}
		for i, n := range weights {
			if n > 0 {
				weights[i] = n/2 + 1
			}
		}
	}
	var next uint32
	for l := 1; l <= 16; l++ {
		for s := range c.lens {
			if c.lens[s] == l {
				c.bits[s] = next
				next++
			}
		}
		next <<= 1
	}
	return c
}

// assign gives each symbol the length of its Huffman code, and returns the
// longest.
func (c *code) assign(count []int) int {
	type node struct {
		n       int
		symbols []int
	}
	var nodes []node
	clear(c.lens)
	for s, n := range count {
		if n > 0 {
			nodes = append(nodes, node{n, []int{s}})
		}
	}
	for len(nodes) > 1 {
		slices.SortStableFunc(nodes, func(a, b node) int { return a.n - b.n })
		m := node{nodes[0].n + nodes[1].n, slices.Concat(nodes[0].symbols, nodes[1].symbols)}
		for _, s := range m.symbols {
			c.lens[s]++
		}
		nodes = append(nodes[2:], m)
	}
	return slices.Max(c.lens)
}

func (c *code) write(w *bitWriter, s int) {
	if c.only < 0 {
		w.bits(c.bits[s], c.lens[s])
	}
}

// distanceSymbol returns the symbol of the distance d, which counts from 0,
// and the number of its extra bits.
func distanceSymbol(d int) (int, int) {
	s := 0
	for d>>s != 0 {
		s++
	}
	return s, max(s-1, 0)
}

// encode encodes the tokens in blocks of at most block tokens. size is the
// number of bytes that they decode to.
func encode(tokens []token, size, block int, v Variant) []byte {
	pbit := 4
	if v == Tiano {
		pbit = 5
	}
	w := &bitWriter{}
	for part := range slices.Chunk(tokens, block) {
		w.bits(uint32(len(part)), 16)
		cCount, pCount := make([]int, nc), make([]int, 1<<pbit-1)
		for _, t := range part {
			if t.length == 0 {
				cCount[t.lit]++
				continue
			}
			cCount[t.length+256-threshold]++
			s, _ := distanceSymbol(t.offset - 1)
			pCount[s]++
		}
		c, p := newCode(cCount), newCode(pCount)
		writeCLens(w, &c)
		writeLens(w, &p, pbit, -1)
		for _, t := range part {
			if t.length == 0 {
				c.write(w, int(t.lit))
				continue
			}
			c.write(w, t.length+256-threshold)
			s, extra := distanceSymbol(t.offset - 1)
			p.write(w, s)
			w.bits(uint32(t.offset-1)&(1<<extra-1), extra)
		}
	}
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(w.b)))
	return append(binary.LittleEndian.AppendUint32(b, uint32(size)), w.b...)
}

// writeLens writes the lengths of the codes of the set t or p.
func writeLens(w *bitWriter, c *code, nbit, special int) {
	if c.only >= 0 {
		w.bits(0, nbit)
		w.bits(uint32(c.only), nbit)
		return
	}
	n := len(c.lens)
	for c.lens[n-1] == 0 {
		n--
	}
	w.bits(uint32(n), nbit)
	for i := 0; i < n; {
		l := c.lens[i]
		i++
		if l < 7 {
			w.bits(uint32(l), 3)
		} else {
			w.bits(1<<(l-3)-2, l-3)
		}
		if i == special {
			k := 0
			for k < 3 && i < len(c.lens) && c.lens[i] == 0 {
				k++
				i++
			}
			w.bits(uint32(k), 2)
		}
	}
}

// writeCLens writes the lengths of the codes of the set c, and before them
// the codes of the set t.
func writeCLens(w *bitWriter, c *code) {
	if c.only >= 0 {
		w.bits(0, tbit)
		w.bits(0, tbit)
		w.bits(0, cbit)
		w.bits(uint32(c.only), cbit)
		return
	}
	n := len(c.lens)
	for c.lens[n-1] == 0 {
		n--
	}
	type run struct {
		symbol, extra, bits int
	}
	var runs []run
	count := make([]int, nt)
	for i := 0; i < n; {
		if l := c.lens[i]; l != 0 {
			runs = append(runs, run{symbol: l + 2})
			i++
			continue
		}
		k := 0
		for i+k < n && c.lens[i+k] == 0 && k < 19+1<<cbit {
			k++
		}
		switch {
		case k < 3:
			k = 1
			runs = append(runs, run{})
		case k < 19:
			runs = append(runs, run{1, k - 3, 4})
		case k == 19:
			k = 18
			runs = append(runs, run{1, k - 3, 4})
		default:
			runs = append(runs, run{2, k - 20, cbit})
		}
		i += k
	}
	for _, r := range runs {
		count[r.symbol]++
	}
	t := newCode(count)
	writeLens(w, &t, tbit, 3)
	w.bits(uint32(n), cbit)
	for _, r := range runs {
		t.write(w, r.symbol)
		w.bits(uint32(r.extra), r.bits)
	}
}

// expand returns the bytes that the tokens decode to.
func expand(tokens []token) []byte {
	var b []byte
	for _, t := range tokens {
		if t.length == 0 {
			b = append(b, t.lit)
		}
		for range t.length {
			b = append(b, b[len(b)-t.offset])
		}
	}
	return b
}

// tokenize finds matches in b, at most window bytes back.
func tokenize(b []byte, window int) []token {
	var out []token
	last := map[[3]byte]int{}
	for i := 0; i < len(b); {
		t := token{lit: b[i]}
		if i+3 <= len(b) {
			k := [3]byte(b[i:])
			if j, ok := last[k]; ok && i-j <= window {
				n := 3
				for n < maxMatch && i+n < len(b) && b[i+n] == b[j+n] {
					n++
				}
				t = token{length: n, offset: i - j}
			}
			last[k] = i
		}
		out = append(out, t)
		i += max(t.length, 1)
	}
	return out
}
