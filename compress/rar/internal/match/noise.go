// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/noise.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package match

import "encoding/binary"

// NoiseReach is the number of bytes from a position that a Noise looks at.
const NoiseReach = 2048

// NoiseCell is the size of the cells of NewNoiseCells.
const NoiseCell = 64 << 10

const (
	// maxSquares is the largest sum of the squares of the counts of the byte
	// values that is noise. It is 15% over the mean of random bytes.
	maxSquares = (NoiseReach + NoiseReach*(NoiseReach-1)/256) * 23 / 20
	// One noise position in anchorRate is searched, so that a copy of noise
	// is found.
	anchorBits = 5
	// kept is the number of the latest verdicts that a Noise keeps.
	kept = 256
	// slideAhead is the number of positions that a Noise judges at once.
	slideAhead = 64
	// stride is the number of positions that a Noise tries to clear at once.
	stride = NoiseReach / 2
)

// Noise tells where the input looks like noise, such as data that is already
// compressed, so that a finder can leave those positions out. It is fast for
// positions in about rising order. A verdict depends only on the bytes from
// the position onwards, and on the cells.
type Noise struct {
	counts  [256]uint32
	squares uint32
	// at is the position that counts starts at, or -1.
	at int
	// verdicts holds the verdicts at at and before it.
	verdicts [kept / 32]uint32
	held     int
	// slidingUntil is where the next stride starts.
	slidingUntil       int
	clearFrom, clearTo int
	// cells is where a cell starts, or -1 for none.
	cells int
}

// NewNoise makes a Noise without cells.
func NewNoise() *Noise {
	return NewNoiseCells(-1)
}

// NewNoiseCells makes a Noise that never calls a position noise when the bytes
// that it looks at cross into another cell. The cells count both ways from
// origin.
func NewNoiseCells(origin int) *Noise {
	n := &Noise{}
	n.Reset(origin)
	return n
}

// Reset makes n what NewNoiseCells gives.
func (n *Noise) Reset(origin int) {
	*n = Noise{at: -1, cells: origin}
}

// Skips tells whether a finder leaves pos out, so that it neither inserts pos
// nor searches at it.
func (n *Noise) Skips(input []byte, pos int) bool {
	if pos >= n.clearFrom && pos < n.clearTo {
		return false
	}
	return n.IsNoise(input, pos) && !isAnchor(input, pos)
}

// isAnchor tells whether a noise position is searched nevertheless. Its own
// four bytes tell, so every copy has the same anchors.
func isAnchor(input []byte, pos int) bool {
	if pos+4 > len(input) {
		return false
	}
	return Mix(binary.LittleEndian.Uint32(input[pos:]), anchorBits) == 0
}

func (n *Noise) crossesCells(pos int) bool {
	return n.cells >= 0 && (pos-n.cells)&(NoiseCell-1) > NoiseCell-NoiseReach
}

// IsNoise tells whether the bytes from pos look like noise. The position must
// have NoiseReach bytes, or it is not noise.
func (n *Noise) IsNoise(input []byte, pos int) bool {
	if pos > len(input)-NoiseReach || n.crossesCells(pos) || pos >= n.clearFrom && pos < n.clearTo {
		return false
	}
	if n.at >= 0 {
		if pos <= n.at {
			if n.at-pos < n.held {
				return n.verdict(pos)
			}
		} else if pos < n.slidingUntil {
			n.slideFrom(input, pos)
			return n.verdict(pos)
		}
	}
	return n.nextStride(input, pos)
}

func (n *Noise) verdict(pos int) bool {
	return n.verdicts[pos/32%(kept/32)]>>(pos%32)&1 != 0
}

// slideFrom slides to pos, and on as far as the stride and the input go.
func (n *Noise) slideFrom(input []byte, pos int) {
	n.slide(input, min(pos+slideAhead-1, n.slidingUntil-1, len(input)-NoiseReach))
}

// nextStride starts a stride at pos. It clears the stride by the bytes that
// all its positions look at, if they say enough.
func (n *Noise) nextStride(input []byte, pos int) bool {
	if sharedSquares(input[pos+stride-1:pos+NoiseReach]) > maxSquares {
		n.clearFrom, n.clearTo = pos, pos+stride
		return false
	}
	n.slidingUntil = pos + stride
	if n.at >= 0 && n.at < pos && pos-n.at <= NoiseReach {
		n.slideFrom(input, pos)
	} else {
		n.restart(input, pos)
		if pos < len(input)-NoiseReach {
			n.slideFrom(input, pos+1)
		}
	}
	return n.verdict(pos)
}

// slide moves the counts on to pos, and judges each position on the way.
func (n *Noise) slide(input []byte, pos int) {
	moved := pos - n.at
	squares := n.squares
	outs := input[n.at : n.at+moved]
	ins := input[n.at+NoiseReach:]
	ins = ins[:len(outs)]
	at := n.at + 1
	for i, out := range outs {
		c := &n.counts[out]
		squares -= 2*(*c) - 1
		*c--
		c = &n.counts[ins[i]]
		squares += 2*(*c) + 1
		*c++
		n.judge(at+i, squares)
	}
	n.squares = squares
	n.at = pos
	n.held = min(n.held+moved, kept)
}

func (n *Noise) judge(pos int, squares uint32) {
	word, bit := &n.verdicts[pos/32%(kept/32)], uint32(1)<<(pos%32)
	if squares <= maxSquares {
		*word |= bit
	} else {
		*word &^= bit
	}
}

func (n *Noise) restart(input []byte, pos int) {
	clear(n.counts[:])
	for _, b := range input[pos : pos+NoiseReach] {
		n.counts[b]++
	}
	n.squares = 0
	for _, c := range n.counts {
		n.squares += c * c
	}
	n.at = pos
	n.judge(pos, n.squares)
	n.held = 1
}

// sharedSquares gives the sum of the squares of the counts of the byte values.
func sharedSquares(b []byte) uint32 {
	counts := Counts(b)
	sum := uint32(0)
	for _, c := range counts {
		sum += c * c
	}
	return sum
}

// NoiseCellsAgree tells whether a Noise with the cells of one and a Noise with
// the cells of other give the same verdicts from start to end. Each position
// must have NoiseReach bytes of input.
func NoiseCellsAgree(input []byte, start, end, one, other int) bool {
	if (one-other)&(NoiseCell-1) == 0 {
		return true
	}
	a, b := Noise{cells: one}, Noise{cells: other}
	scan := NewNoise()
	for pos := start; pos < end; pos++ {
		if a.crossesCells(pos) != b.crossesCells(pos) && scan.IsNoise(input, pos) {
			return false
		}
	}
	return true
}
