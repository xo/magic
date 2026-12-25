package arj

import (
	"cmp"
	"slices"
)

// bitWriter writes bits, the high bit of each byte first.
type bitWriter struct {
	b    []byte
	hold uint64
	n    int
}

func (w *bitWriter) write(v, n int) {
	w.hold, w.n = w.hold<<n|uint64(v), w.n+n
	for ; w.n >= 8; w.n -= 8 {
		w.b = append(w.b, byte(w.hold>>(w.n-8)))
	}
}

func (w *bitWriter) bytes() []byte {
	if w.n > 0 {
		w.write(0, 8-w.n)
	}
	return w.b
}

// token is a byte, or a match of count bytes from dist+1 bytes back.
type token struct {
	b           byte
	count, dist int
}

// tokens finds the matches of data with a table of the last place of each 3
// bytes.
func tokens(data []byte, maxDist int) []token {
	last := map[[3]byte]int{}
	var ts []token
	note := func(i int) {
		if i+3 <= len(data) {
			last[[3]byte(data[i:])] = i
		}
	}
	for i := 0; i < len(data); {
		n, at := 0, -1
		if i+3 <= len(data) {
			if p, ok := last[[3]byte(data[i:])]; ok && i-p <= maxDist {
				at = p
				for n < 256 && i+n < len(data) && data[p+n] == data[i+n] {
					n++
				}
			}
		}
		if n < minMatch {
			ts = append(ts, token{b: data[i]})
			note(i)
			i++
			continue
		}
		ts = append(ts, token{count: n, dist: i - at - 1})
		for range n {
			note(i)
			i++
		}
	}
	return ts
}

// encode packs data with method. A block holds at most blockSize commands.
func encode(data []byte, method, blockSize int) []byte {
	w := &bitWriter{}
	if method == fastest {
		for _, t := range tokens(data, 15800) {
			if t.count == 0 {
				w.write(0, 1)
				w.write(int(t.b), 8)
				continue
			}
			w.value(t.count-minMatch+1, 0, 7)
			w.value(t.dist, 9, 13)
		}
		// The encoder of ARJ writes more bits, because its decoder reads
		// ahead.
		w.write(0, 16)
		return w.bytes()
	}
	for block := range slices.Chunk(tokens(data, 26000), blockSize) {
		w.block(block)
	}
	return w.bytes()
}

// value writes v as Reader.value reads it.
func (w *bitWriter) value(v, from, to int) {
	n := from
	for ; n < to && v >= 1<<n; n++ {
		v -= 1 << n
		w.write(1, 1)
	}
	if n < to {
		w.write(0, 1)
	}
	w.write(v, n)
}

// block writes the commands of ts as one block.
func (w *bitWriter) block(ts []token) {
	var commands [numCommands]int
	var offsets [numOffsets]int
	for _, t := range ts {
		if t.count == 0 {
			commands[t.b]++
			continue
		}
		commands[256+t.count-minMatch]++
		offsets[bitsOf(t.dist)]++
	}
	w.write(len(ts), 16)

	// The lengths of the codes of the commands, with runs of 0.
	clens, ccodes := huffman(commands[:])
	type sym struct{ c, extra, bits int }
	var syms []sym
	var freq [numLengths]int
	n := len(clens)
	for n > 0 && clens[n-1] == 0 {
		n--
	}
	for i := 0; i < n; i++ {
		s := sym{c: clens[i] + 2}
		if clens[i] == 0 {
			run := 1
			for i+run < n && clens[i+run] == 0 {
				run++
			}
			switch {
			case run >= 20:
				run = min(run, 531)
				s = sym{2, run - 20, 9}
			case run >= 3:
				run = min(run, 18)
				s = sym{1, run - 3, 4}
			default:
				run, s = 1, sym{}
			}
			i += run - 1
		}
		syms = append(syms, s)
		freq[s.c]++
	}
	if one := only(commands[:]); one >= 0 {
		w.write(0, 5)
		w.write(0, 5)
		w.write(0, 9)
		w.write(one, 9)
	} else {
		lens, codes := huffman(freq[:])
		w.lengths(lens, only(freq[:]), true)
		w.write(n, 9)
		for _, s := range syms {
			w.write(codes[s.c], lens[s.c])
			w.write(s.extra, s.bits)
		}
	}
	olens, ocodes := huffman(offsets[:])
	w.lengths(olens, only(offsets[:]), false)
	for _, t := range ts {
		if t.count == 0 {
			w.write(ccodes[t.b], clens[t.b])
			continue
		}
		c, o := 256+t.count-minMatch, bitsOf(t.dist)
		w.write(ccodes[c], clens[c])
		w.write(ocodes[o], olens[o])
		if o > 1 {
			w.write(t.dist&(1<<(o-1)-1), o-1)
		}
	}
}

// lengths writes a small table of lengths, or the one value that it holds.
func (w *bitWriter) lengths(lens []int, one int, skip bool) {
	n := len(lens)
	for n > 0 && lens[n-1] == 0 {
		n--
	}
	if one >= 0 || n == 0 {
		w.write(0, 5)
		w.write(max(one, 0), 5)
		return
	}
	w.write(n, 5)
	for i := 0; i < n; i++ {
		if skip && i == 3 {
			k := 0
			for k < 3 && i+k < n && lens[i+k] == 0 {
				k++
			}
			w.write(k, 2)
			if i += k; i >= n {
				break
			}
		}
		if lens[i] < 7 {
			w.write(lens[i], 3)
			continue
		}
		w.write(1<<(lens[i]-3)-2, lens[i]-3)
	}
}

// bitsOf is the count of the bits of v.
func bitsOf(v int) int {
	n := 0
	for ; v > 0; v >>= 1 {
		n++
	}
	return n
}

// only is the one value that freq holds, or -1.
func only(freq []int) int {
	one := -1
	for v, n := range freq {
		if n > 0 {
			if one >= 0 {
				return -1
			}
			one = v
		}
	}
	return one
}

// huffman gives the length and the code of each value of freq. A code of one
// value has no bits.
func huffman(freq []int) ([]int, []int) {
	lens, codes := make([]int, len(freq)), make([]int, len(freq))
	freq = slices.Clone(freq)
	for {
		type node struct {
			n      int
			values []int
		}
		var ns []node
		for v, n := range freq {
			lens[v] = 0
			if n > 0 {
				ns = append(ns, node{n, []int{v}})
			}
		}
		for len(ns) > 1 {
			slices.SortStableFunc(ns, func(a, b node) int { return cmp.Compare(a.n, b.n) })
			m := node{ns[0].n + ns[1].n, slices.Concat(ns[0].values, ns[1].values)}
			for _, v := range m.values {
				lens[v]++
			}
			ns = append(ns[2:], m)
		}
		if slices.Max(lens) <= maxCodeLen {
			break
		}
		// Too deep: make the values more alike.
		for v, n := range freq {
			if n > 0 {
				freq[v] = n/2 + 1
			}
		}
	}
	code := 0
	for n := 1; n <= maxCodeLen; n++ {
		for v, l := range lens {
			if l == n {
				codes[v] = code
				code++
			}
		}
		code <<= 1
	}
	return lens, codes
}
