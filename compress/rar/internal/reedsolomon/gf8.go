// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/recovery/rar3/implementation.rs of the crate rars,
// at the commit that docs/upstream/upstreams.tsv names (D74).

package reedsolomon

import "sync"

const (
	// Order8 is the number of elements of GF(2^8) that are not zero. A codeword
	// has at most this many symbols.
	Order8 = 255

	poly8 = 0x11d
)

type field8 struct {
	exp [2 * Order8]byte
	log [Order8 + 1]byte
}

var table8 = sync.OnceValue(func() *field8 {
	f := new(field8)
	value := 1
	for i := range Order8 {
		f.log[value] = byte(i)
		f.exp[i] = byte(value)
		f.exp[i+Order8] = byte(value)
		value <<= 1
		if value > 0xff {
			value ^= poly8
		}
	}
	return f
})

func (f *field8) mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return f.exp[int(f.log[a])+int(f.log[b])]
}

// Mul8 multiplies in GF(2^8).
func Mul8(a, b byte) byte { return table8().mul(a, b) }

// Exp8 gives the generator of GF(2^8) to the power of n, from 0 to 509.
func Exp8(n int) byte { return table8().exp[n] }

// Coder8 is the Reed-Solomon code of the recovery volumes of RAR 3. A codeword
// is one byte of each data volume, and then one of each recovery volume.
type Coder8 struct {
	parity    int
	field     *field8
	generator []byte
}

// NewCoder8 makes the code with some number of parity symbols, from 1 to 255.
func NewCoder8(parity int) (*Coder8, error) {
	if parity <= 0 || parity > Order8 {
		return nil, ErrParity
	}
	c := &Coder8{parity: parity, field: table8()}
	c.generator = make([]byte, parity)
	c.generator[0] = 1
	factor := make([]byte, parity)
	for i := 1; i <= parity; i++ {
		factor[0] = c.field.exp[i]
		if parity > 1 {
			factor[1] = 1
		}
		c.generator = c.multiply(factor, c.generator)
	}
	return c, nil
}

// Encode gives the parity symbols of data.
func (c *Coder8) Encode(data []byte) []byte {
	shift := make([]byte, c.parity)
	for _, b := range data {
		feedback := b ^ shift[c.parity-1]
		for i := c.parity - 1; i > 0; i-- {
			shift[i] = shift[i-1] ^ c.field.mul(c.generator[i], feedback)
		}
		shift[0] = c.field.mul(c.generator[0], feedback)
	}
	for i, j := 0, len(shift)-1; i < j; i, j = i+1, j-1 {
		shift[i], shift[j] = shift[j], shift[i]
	}
	return shift
}

// Matrix gives the code as a matrix, with a row for each parity symbol and a
// column for each of the data symbols.
func (c *Coder8) Matrix(data int) (*Matrix8, error) {
	if data <= 0 || data+c.parity > Order8 {
		return nil, ErrCodeword
	}
	// The code is linear, so the parity of a single one is a column.
	m := NewMatrix8(c.parity, data)
	unit := make([]byte, data)
	for col := range data {
		unit[col] = 1
		for row, cell := range c.Encode(unit) {
			m.Set(row, col, cell)
		}
		unit[col] = 0
	}
	return m, nil
}

// Correct repairs the symbols of a codeword at the erasures, in place.
func (c *Coder8) Correct(codeword []byte, erasures []int) error {
	f, size := c.field, len(codeword)
	if size == 0 || size > Order8 {
		return ErrCodeword
	}
	if len(erasures) > c.parity {
		return ErrErasures
	}
	for _, i := range erasures {
		if i < 0 || i >= size {
			return ErrCodeword
		}
	}

	syndromes := make([]byte, c.parity)
	valid := true
	for i := range syndromes {
		var sum byte
		for _, b := range codeword {
			sum = b ^ f.mul(f.exp[i+1], sum)
		}
		syndromes[i] = sum
		valid = valid && sum == 0
	}
	if valid {
		return nil
	}
	if len(erasures) == 0 {
		return ErrDecode
	}

	locator := make([]byte, c.parity+1)
	locator[0] = 1
	for _, erasure := range erasures {
		multiplier := f.exp[size-erasure-1]
		for i := c.parity; i > 0; i-- {
			locator[i] ^= f.mul(multiplier, locator[i-1])
		}
	}
	evaluator := c.multiply(locator, syndromes)

	// Roots 0 and 255 are the same element, so a codeword of full length must
	// not search both.
	for root := Order8 + 1 - size; root <= Order8; root++ {
		var sum byte
		for power, coefficient := range locator {
			sum ^= f.mul(f.exp[power*root%Order8], coefficient)
		}
		if sum != 0 {
			continue
		}
		var denominator, numerator byte
		for i := 1; i <= c.parity; i += 2 {
			denominator ^= f.mul(locator[i], f.exp[root*(i-1)%Order8])
		}
		if denominator == 0 {
			return ErrDecode
		}
		for i, coefficient := range evaluator {
			numerator ^= f.mul(coefficient, f.exp[root*i%Order8])
		}
		codeword[size-1-(Order8-root)] ^= f.mul(numerator, f.exp[Order8-int(f.log[denominator])])
	}
	return nil
}

// multiply gives the low terms of a product of polynomials, one for each
// parity symbol.
func (c *Coder8) multiply(left, right []byte) []byte {
	out := make([]byte, c.parity)
	for i := range out {
		if left[i] == 0 {
			continue
		}
		for j := range c.parity - i {
			out[i+j] ^= c.field.mul(left[i], right[j])
		}
	}
	return out
}

// Matrix8 is a matrix over GF(2^8).
type Matrix8 struct {
	rows, cols int
	cells      []byte
}

// NewMatrix8 makes a matrix of zeros.
func NewMatrix8(rows, cols int) *Matrix8 {
	return &Matrix8{rows: rows, cols: cols, cells: make([]byte, rows*cols)}
}

// Rows gives the number of rows, which are the outputs of a sum.
func (m *Matrix8) Rows() int { return m.rows }

// Cols gives the number of columns, which are the inputs of a sum.
func (m *Matrix8) Cols() int { return m.cols }

// At gives one cell.
func (m *Matrix8) At(row, col int) byte { return m.cells[row*m.cols+col] }

// Set sets one cell.
func (m *Matrix8) Set(row, col int, cell byte) { m.cells[row*m.cols+col] = cell }

// Sum8 adds scaled shards into the rows of a matrix, for one stripe of the
// shards at a time. It holds eight rows in each uint64, so one lookup
// multiplies for all eight.
type Sum8 struct {
	m     *Matrix8
	width int
	acc   []uint64
	max   int
	t     tables
}

// NewSum8 makes the sums of a matrix for stripes of up to width bytes. It holds
// about width bytes for each row, and at least eight times width.
func NewSum8(m *Matrix8, width int) *Sum8 {
	groups := (m.rows + lanes8 - 1) / lanes8
	return &Sum8{m: m, width: width, max: width, acc: make([]uint64, groups*width)}
}

// Reset clears the sums for the next stripe, which must not be wider than the
// first.
func (s *Sum8) Reset(width int) {
	if width > s.max {
		panic("reedsolomon: invalid stripe width")
	}
	s.width = width
	clear(s.acc)
}

// Add adds the inputs of the matrix from column col up. An input can be shorter
// than the stripe, and counts as if zeros followed.
func (s *Sum8) Add(col int, inputs ...[]byte) {
	for ; len(inputs) > 2*Batch; inputs, col = inputs[2*Batch:], col+2*Batch {
		s.Add(col, inputs[:2*Batch]...)
	}
	shortest := s.width
	for _, input := range inputs {
		shortest = min(shortest, len(input))
	}
	for group := 0; group*lanes8 < s.m.rows; group++ {
		for i := range inputs {
			var packed uint64
			for lane := range min(lanes8, s.m.rows-group*lanes8) {
				packed |= uint64(s.m.At(group*lanes8+lane, col+i)) << (8 * lane)
			}
			fill(&s.t[i], packed, double8)
		}
		acc := s.acc[group*s.width : (group+1)*s.width]
		done := 0
		if len(inputs) == 2*Batch {
			done = shortest
			addBatch8(acc[:done], (*[2 * Batch][]byte)(inputs), &s.t)
		}
		for i, input := range inputs {
			t := &s.t[i]
			for at := done; at < len(input); at++ {
				acc[at] ^= t[input[at]]
			}
		}
	}
}

func addBatch8(acc []uint64, inputs *[2 * Batch][]byte, t *tables) {
	n := len(acc)
	a, b, c, d := inputs[0][:n], inputs[1][:n], inputs[2][:n], inputs[3][:n]
	e, f, g, h := inputs[4][:n], inputs[5][:n], inputs[6][:n], inputs[7][:n]
	for i := range acc {
		acc[i] ^= t[0][a[i]] ^ t[1][b[i]] ^ t[2][c[i]] ^ t[3][d[i]] ^
			t[4][e[i]] ^ t[5][f[i]] ^ t[6][g[i]] ^ t[7][h[i]]
	}
}

// Row copies the sum of one row to dst. If dst is shorter than the stripe, it
// gets the start.
func (s *Sum8) Row(row int, dst []byte) {
	acc := s.acc[row/lanes8*s.width:][:s.width]
	shift := 8 * (row % lanes8)
	for i := range dst {
		dst[i] = byte(acc[i] >> shift)
	}
}

// double8 multiplies eight packed elements by x.
func double8(v uint64) uint64 {
	const top = 0x8080808080808080
	return v&^top<<1 ^ v&top>>7*(poly8&0xff)
}
