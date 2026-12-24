package match

import (
	"bytes"
	"math/bits"
	"math/rand/v2"
	"slices"
	"testing"
)

// sample makes bytes of few values that also repeat older parts.
func sample(r *rand.Rand, n int) []byte {
	b := make([]byte, 0, n)
	for len(b) < n {
		if len(b) > 10 && r.IntN(4) == 0 {
			at := r.IntN(len(b))
			b = append(b, b[at:min(at+1+r.IntN(60), len(b))]...)
			continue
		}
		b = append(b, byte(r.IntN(6)))
	}
	return b[:n]
}

// newest gives the length of the longest match at pos, and its nearest
// distance.
func newest(input []byte, pos, limit, reach int) (length, distance int) {
	for d := 1; d <= min(pos, reach); d++ {
		if n := Length(input, pos, d, limit); n > length {
			length, distance = n, d
		}
	}
	return length, distance
}

func TestLength(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 1))
	b := sample(r, 400)
	for range 5000 {
		pos := 1 + r.IntN(len(b))
		d := 1 + r.IntN(pos)
		limit := r.IntN(60)
		exp := 0
		for exp < limit && pos+exp < len(b) && b[pos+exp] == b[pos-d+exp] {
			exp++
		}
		if got := Length(b, pos, d, limit); got != exp {
			t.Fatalf("position %d, distance %d: expected %d, got: %d", pos, d, exp, got)
		}
	}
}

// A tree without a limit on its nodes finds the longest match. Its window
// here is smaller than the input.
func TestTreeFindsTheLongestMatch(t *testing.T) {
	t.Parallel()
	const window, limit = 1 << 10, 40
	r := rand.New(rand.NewPCG(2, 1))
	b := sample(r, 5000)
	tree := NewTree(window)
	var out []Run
	for pos := range len(b) - limit {
		out = tree.Matches(b, pos, limit, window-1, Cut{Nodes: 1 << 20}, out[:0])
		n, d := newest(b, pos, limit, window-1)
		if n < 4 {
			if len(out) != 0 {
				t.Fatalf("position %d: expected no match, got: %v", pos, out)
			}
			continue
		}
		if len(out) == 0 {
			t.Fatalf("position %d: expected a match of %d, got: none", pos, n)
		}
		got := out[len(out)-1]
		if int(got.Length) < n || n < limit && int(got.Distance) != d {
			t.Fatalf("position %d: expected %d at %d, got: %d at %d", pos, n, d, got.Length, got.Distance)
		}
		if !slices.IsSortedFunc(out, func(a, b Run) int { return int(a.Length) - int(b.Length) }) {
			t.Fatalf("position %d: expected lengths that rise, got: %v", pos, out)
		}
	}
}

func TestLinksFindTheLongestMatch(t *testing.T) {
	t.Parallel()
	const reach, limit = 700, 40
	r := rand.New(rand.NewPCG(3, 1))
	b := sample(r, 4000)
	links := NewLinks(b, 0, len(b), nil)
	var out []Run
	for pos := range len(b) - limit {
		out = links.Improving(b, pos, limit, reach, 1<<20, limit, out[:0])
		n, d := newest(b, pos, limit, reach)
		if n < 4 {
			n, d = 0, 0
		}
		var got Run
		if len(out) != 0 {
			got = out[len(out)-1]
		}
		if int(got.Length) != n || int(got.Distance) != d {
			t.Fatalf("position %d: expected %d at %d, got: %d at %d", pos, n, d, got.Length, got.Distance)
		}
	}
}

// The index does not compare bytes, so a stretch without a copy can get the
// position of another one. The test does not look at those.
func TestStretches(t *testing.T) {
	t.Parallel()
	const span = 32
	r := rand.New(rand.NewPCG(4, 2))
	unit := make([]byte, 100)
	for i := range unit {
		unit[i] = byte(r.IntN(256))
	}
	b := bytes.Repeat(unit, 6)
	s := NewStretches(1<<22, span)
	ahead := make([]int, 3)
	for pos := range len(b) - span - len(ahead) {
		got := s.Insert(b, pos)
		if exp := pos - len(unit); exp >= 0 && got != exp {
			t.Fatalf("position %d: expected %d, got: %d", pos, exp, got)
		}
		s.DistancesAhead(b, pos, ahead)
		for i, got := range ahead {
			if exp := len(unit); pos+1+i >= exp && got != exp {
				t.Fatalf("position %d, ahead %d: expected %d, got: %d", pos, i, exp, got)
			}
		}
	}
}

func TestNoise(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(5, 1))
	noise := make([]byte, 20000)
	for i := range noise {
		noise[i] = byte(r.IntN(256))
	}
	b := slices.Concat(noise, bytes.Repeat([]byte("the same words again. "), 1000))
	n := NewNoise()
	count := [2]int{}
	for pos := range len(b) - NoiseReach {
		if n.IsNoise(b, pos) {
			count[min(pos/len(noise), 1)]++
		}
	}
	if count[0] < len(noise)*9/10 || count[1] != 0 {
		t.Errorf("expected noise in the first part only, got: %v", count)
	}
}

func TestLengthsAreAPrefixCode(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(6, 1))
	for range 500 {
		freqs := make([]int, 1+r.IntN(300))
		used := 0
		for i := range freqs {
			if r.IntN(3) != 0 {
				freqs[i] = 1 + r.IntN(1+1<<r.IntN(20))
				used++
			}
		}
		lengths := Lengths(nil, freqs, 15)
		sum := 0
		for i, n := range lengths {
			if (n == 0) != (freqs[i] == 0) || n > 15 {
				t.Fatalf("expected a length for frequency %d, got: %d", freqs[i], n)
			}
			if n != 0 {
				sum += 1 << (15 - n)
			}
		}
		if used > 1 && sum != 1<<15 || sum > 1<<15 {
			t.Fatalf("expected a complete code, got: %d of %d", sum, 1<<15)
		}
		codes := Codes(nil, lengths)
		for i, a := range codes {
			for _, b := range codes[:i] {
				if a.Len != 0 && b.Len != 0 {
					n := min(a.Len, b.Len)
					if a.Bits>>(a.Len-n) == b.Bits>>(b.Len-n) {
						t.Fatalf("expected codes without a common start, got: %v and %v", a, b)
					}
				}
			}
		}
	}
}

func TestLevelTokens(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(7, 1))
	for range 500 {
		lengths, base := make([]uint8, 400), make([]uint8, 400)
		for at := 0; at < len(lengths); {
			v, n := uint8(r.IntN(16)*r.IntN(2)), 1+r.IntN(200)
			for ; n > 0 && at < len(lengths); n-- {
				lengths[at], base[at] = v, uint8(r.IntN(16))
				at++
			}
		}
		for _, base := range [][]uint8{nil, base} {
			var got []uint8
			for _, token := range LevelTokens(nil, lengths, base) {
				n := int(token.Extra)
				switch token.Symbol {
				case 16, 17:
					n += 3 + int(token.Symbol-16)*8
					for range n {
						got = append(got, got[len(got)-1])
					}
				case 18, 19:
					n += 3 + int(token.Symbol-18)*8
					got = append(got, make([]uint8, n)...)
				default:
					v := token.Symbol
					if base != nil {
						v = (v + base[len(got)]) & 15
					}
					got = append(got, v)
				}
			}
			if !bytes.Equal(got, lengths) {
				t.Fatalf("expected %v, got: %v", lengths, got)
			}
		}
	}
}

func TestSlots(t *testing.T) {
	t.Parallel()
	for v := range 256 {
		if slot, extra := LengthSlot(v); LengthBases[slot]+extra != v || extra>>LengthBits[slot] != 0 {
			t.Errorf("length %d: expected its slot, got: %d and %d", v, slot, extra)
		}
		if slot, extra := ShortSlot(v); ShortBases[slot]+extra != v || extra>>ShortBits[slot] != 0 {
			t.Errorf("short offset %d: expected its slot, got: %d and %d", v, slot, extra)
		}
	}
	for v := 0; v < 4<<20; v += 1 + v/50 {
		if slot, extra := OffsetSlot(v); OffsetBases[slot]+extra != v || extra>>OffsetBits[slot] != 0 {
			t.Errorf("offset %d: expected its slot, got: %d and %d", v, slot, extra)
		}
	}
}

func TestBitWriter(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(8, 1))
	w := NewBitWriter(nil)
	var exp []bool //nolint:prealloc // each width is random
	for range 3000 {
		n := uint(r.IntN(33))
		v := r.Uint64() & (1<<n - 1)
		w.Write(v, n)
		for i := range n {
			exp = append(exp, v>>(n-1-i)&1 != 0)
		}
		if w.BitLen() != len(exp) {
			t.Fatalf("expected %d bits, got: %d", len(exp), w.BitLen())
		}
	}
	got := w.Finish()
	if len(got) != (len(exp)+7)/8 {
		t.Fatalf("expected %d bytes, got: %d", (len(exp)+7)/8, len(got))
	}
	for i, bit := range exp {
		if bits.Reverse8(got[i/8])>>(i%8)&1 != 0 != bit {
			t.Fatalf("bit %d: expected %t, got: %t", i, bit, !bit)
		}
	}
}

func TestCounts(t *testing.T) {
	t.Parallel()
	b := sample(rand.New(rand.NewPCG(9, 1)), 1003)
	var exp [256]uint32
	for _, v := range b {
		exp[v]++
	}
	got := Counts(b)
	if got != exp {
		t.Errorf("expected %v, got: %v", exp, got)
	}
	if e := Entropy(&[256]uint32{4, 4, 4, 4}); e != 2 {
		t.Errorf("expected the entropy of 4 equal symbols, got: %v", e)
	}
}
