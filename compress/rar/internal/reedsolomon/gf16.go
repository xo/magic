// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the field and the matrices of
// src/recovery/rar5/implementation.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package reedsolomon

import (
	"encoding/binary"
	"sync"
)

const (
	// Order16 is the number of elements of GF(2^16) that are not zero. The data
	// and parity shards of one code are at most this many.
	Order16 = 65535

	poly16 = 0x1100b
)

type field16 struct {
	exp [2 * Order16]uint16
	log [Order16 + 1]uint16
}

// table16 makes the tables on first use, because most programs never repair.
var table16 = sync.OnceValue(func() *field16 {
	f := new(field16)
	value := uint32(1)
	for i := range Order16 {
		f.log[value] = uint16(i)
		f.exp[i] = uint16(value)
		f.exp[i+Order16] = uint16(value)
		value <<= 1
		if value > 0xffff {
			value ^= poly16
		}
	}
	return f
})

// Mul16 multiplies in GF(2^16).
func Mul16(a, b uint16) uint16 {
	if a == 0 || b == 0 {
		return 0
	}
	f := table16()
	return f.exp[int(f.log[a])+int(f.log[b])]
}

// Inv16 gives the inverse of an element that is not zero.
func Inv16(a uint16) (uint16, error) {
	if a == 0 {
		return 0, ErrSingular
	}
	f := table16()
	return f.exp[Order16-int(f.log[a])], nil
}

// Matrix16 is a matrix over GF(2^16).
type Matrix16 struct {
	rows, cols int
	cells      []uint16
}

// Rows gives the number of rows, which are the outputs of a sum.
func (m *Matrix16) Rows() int { return m.rows }

// Cols gives the number of columns, which are the inputs of a sum.
func (m *Matrix16) Cols() int { return m.cols }

// At gives one cell.
func (m *Matrix16) At(row, col int) uint16 { return m.cells[row*m.cols+col] }

// Cauchy16 gives the rows of the encoder matrix of RAR 5 for a code of data
// shards. Row r and column c hold the inverse of (data + r) XOR c. If rows is
// nil, the matrix has the first count rows.
func Cauchy16(data int, rows []int, count int) (*Matrix16, error) {
	if rows != nil {
		count = len(rows)
	}
	if data <= 0 || count <= 0 || data >= Order16 {
		return nil, ErrShards
	}
	m := &Matrix16{rows: count, cols: data, cells: make([]uint16, count*data)}
	f := table16()
	for i := range count {
		row := i
		if rows != nil {
			row = rows[i]
		}
		// The position of a row is past every column, so no cell is zero.
		if row < 0 || row >= Order16-data {
			return nil, ErrShards
		}
		cells := m.cells[i*data : (i+1)*data]
		for col := range cells {
			cells[col] = f.exp[Order16-int(f.log[(row+data)^col])]
		}
	}
	return m, nil
}

// InverseCauchy16 inverts the square matrix that some rows and some columns of
// the encoder matrix make. The columns are the missing data shards, and the
// rows are the parity shards that take their place. It fails with ErrSingular
// if a row or a column is there twice.
//
// rars eliminates, which takes cubic time. A Cauchy matrix has an inverse in
// closed form, and an inverse is unique, so the result is the same.
func InverseCauchy16(data int, rows, cols []int) (*Matrix16, error) {
	n := len(rows)
	if n == 0 || n != len(cols) || data <= 0 || data >= Order16 {
		return nil, ErrShards
	}
	for i := range n {
		if rows[i] < 0 || rows[i] >= Order16-data || cols[i] < 0 || cols[i] >= data {
			return nil, ErrShards
		}
	}
	f := table16()
	// With x for the rows and y for the columns, cell (i, j) of the inverse is
	//
	//	prod(x[j]+y[k]) prod(x[k]+y[i])
	//	-------------------------------------------------
	//	(x[j]+y[i]) prod(x[j]+x[k]) prod(y[i]+y[k])
	//
	// where the products below leave out the zero. Each product depends on i or
	// on j alone, so all of them take quadratic time.
	byRow, byCol := make([]int, n), make([]int, n)
	for i := range n {
		x, y := rows[i]+data, cols[i]
		var above, below, aboveCol, belowCol int
		for k := range n {
			above += int(f.log[x^cols[k]])
			aboveCol += int(f.log[(rows[k]+data)^y])
			if k == i {
				continue
			}
			if rows[k] == rows[i] || cols[k] == cols[i] {
				return nil, ErrSingular
			}
			below += int(f.log[x^(rows[k]+data)])
			belowCol += int(f.log[y^cols[k]])
		}
		byRow[i] = (above%Order16 - below%Order16 + Order16) % Order16
		byCol[i] = (aboveCol%Order16 - belowCol%Order16 + Order16) % Order16
	}
	m := &Matrix16{rows: n, cols: n, cells: make([]uint16, n*n)}
	for i := range n {
		cells := m.cells[i*n : (i+1)*n]
		for j := range cells {
			log := byRow[j] + byCol[i] - int(f.log[(rows[j]+data)^cols[i]])
			cells[j] = f.exp[(log+Order16)%Order16]
		}
	}
	return m, nil
}

const (
	// Batch is the number of inputs that Sum16 and Sum8 add fastest at once.
	Batch = 4

	lanes16 = 4
	lanes8  = 8
)

// tables holds the products of each byte value for each input byte of one
// step. An entry packs the products of four rows of GF(2^16), or of eight rows
// of GF(2^8).
type tables [2 * Batch][256]uint64

// Sum16 adds scaled shards into the rows of a matrix, for one stripe of the
// shards at a time. The words are little endian. It holds four rows in each
// uint64, so one lookup multiplies for all four.
type Sum16 struct {
	m     *Matrix16
	width int
	acc   []uint64
	max   int
	t     tables
}

// NewSum16 makes the sums of a matrix for stripes of up to width bytes, which
// must be even. It holds about width bytes for each row.
func NewSum16(m *Matrix16, width int) *Sum16 {
	groups := (m.rows + lanes16 - 1) / lanes16
	return &Sum16{m: m, width: width, max: width, acc: make([]uint64, groups*(width/2))}
}

// Reset clears the sums for the next stripe, which must be even and not wider
// than the first.
func (s *Sum16) Reset(width int) {
	if width > s.max || width&1 != 0 {
		panic("reedsolomon: invalid stripe width")
	}
	s.width = width
	clear(s.acc)
}

// Add adds the inputs of the matrix from column col up. An input can be shorter
// than the stripe, even by half a word, and counts as if zeros followed.
func (s *Sum16) Add(col int, inputs ...[]byte) {
	for len(inputs) > Batch {
		s.Add(col, inputs[:Batch]...)
		inputs, col = inputs[Batch:], col+Batch
	}
	// Only inputs of the same length go together.
	for i := 1; i < len(inputs); i++ {
		if len(inputs[i]) != len(inputs[0]) {
			s.Add(col, inputs[:i]...)
			s.Add(col+i, inputs[i:]...)
			return
		}
	}
	if len(inputs) == 0 || len(inputs[0]) == 0 {
		return
	}
	words := s.width / 2
	for group := 0; group*lanes16 < s.m.rows; group++ {
		for i := range inputs {
			var packed uint64
			for lane := range min(lanes16, s.m.rows-group*lanes16) {
				packed |= uint64(s.m.At(group*lanes16+lane, col+i)) << (16 * lane)
			}
			low, high := &s.t[2*i], &s.t[2*i+1]
			packed = fill(low, packed, double16)
			fill(high, packed, double16)
		}
		s.addGroup(s.acc[group*words:(group+1)*words], inputs)
	}
}

func (s *Sum16) addGroup(acc []uint64, inputs [][]byte) {
	t := &s.t
	whole := len(inputs[0]) &^ 7
	if len(inputs) == Batch {
		addBatch16(acc[:whole/2], inputs[0][:whole], inputs[1][:whole], inputs[2][:whole], inputs[3][:whole], t)
	} else {
		for i, input := range inputs {
			addOne16(acc[:whole/2], input[:whole], &t[2*i], &t[2*i+1])
		}
	}
	for i, input := range inputs {
		for at := whole; at < len(input); at++ {
			acc[at/2] ^= t[2*i+at&1][input[at]]
		}
	}
}

func addBatch16(acc []uint64, a, b, c, d []byte, t *tables) {
	for len(acc) >= 4 && len(a) >= 8 && len(b) >= 8 && len(c) >= 8 && len(d) >= 8 {
		wa, wb := binary.LittleEndian.Uint64(a), binary.LittleEndian.Uint64(b)
		wc, wd := binary.LittleEndian.Uint64(c), binary.LittleEndian.Uint64(d)
		acc[0] ^= t[0][byte(wa)] ^ t[1][byte(wa>>8)] ^
			t[2][byte(wb)] ^ t[3][byte(wb>>8)] ^
			t[4][byte(wc)] ^ t[5][byte(wc>>8)] ^
			t[6][byte(wd)] ^ t[7][byte(wd>>8)]
		acc[1] ^= t[0][byte(wa>>16)] ^ t[1][byte(wa>>24)] ^
			t[2][byte(wb>>16)] ^ t[3][byte(wb>>24)] ^
			t[4][byte(wc>>16)] ^ t[5][byte(wc>>24)] ^
			t[6][byte(wd>>16)] ^ t[7][byte(wd>>24)]
		acc[2] ^= t[0][byte(wa>>32)] ^ t[1][byte(wa>>40)] ^
			t[2][byte(wb>>32)] ^ t[3][byte(wb>>40)] ^
			t[4][byte(wc>>32)] ^ t[5][byte(wc>>40)] ^
			t[6][byte(wd>>32)] ^ t[7][byte(wd>>40)]
		acc[3] ^= t[0][byte(wa>>48)] ^ t[1][byte(wa>>56)] ^
			t[2][byte(wb>>48)] ^ t[3][byte(wb>>56)] ^
			t[4][byte(wc>>48)] ^ t[5][byte(wc>>56)] ^
			t[6][byte(wd>>48)] ^ t[7][byte(wd>>56)]
		acc, a, b, c, d = acc[4:], a[8:], b[8:], c[8:], d[8:]
	}
}

func addOne16(acc []uint64, a []byte, low, high *[256]uint64) {
	for len(acc) >= 4 && len(a) >= 8 {
		w := binary.LittleEndian.Uint64(a)
		acc[0] ^= low[byte(w)] ^ high[byte(w>>8)]
		acc[1] ^= low[byte(w>>16)] ^ high[byte(w>>24)]
		acc[2] ^= low[byte(w>>32)] ^ high[byte(w>>40)]
		acc[3] ^= low[byte(w>>48)] ^ high[byte(w>>56)]
		acc, a = acc[4:], a[8:]
	}
}

// Row copies the sum of one row to dst. If dst is shorter than the stripe, it
// gets the start, and dst can end inside a word.
func (s *Sum16) Row(row int, dst []byte) {
	words := s.width / 2
	acc := s.acc[row/lanes16*words:][:words]
	shift := 16 * (row % lanes16)
	for len(dst) >= 8 && len(acc) >= 4 {
		binary.LittleEndian.PutUint64(dst, acc[0]>>shift&0xffff|
			acc[1]>>shift&0xffff<<16|
			acc[2]>>shift&0xffff<<32|
			acc[3]>>shift<<48)
		dst, acc = dst[8:], acc[4:]
	}
	for i := range dst {
		dst[i] = byte(acc[i/2] >> (shift + i%2*8))
	}
}

// fill sets the products of every byte value with packed coefficients, and
// gives the coefficients times 256. A product is linear, so each bit of the
// value adds its product to every entry below it.
func fill(t *[256]uint64, packed uint64, double func(uint64) uint64) uint64 {
	t[0] = 0
	for bit := 1; bit < len(t); bit <<= 1 {
		for i, base := range t[:bit] {
			t[bit|i] = base ^ packed
		}
		packed = double(packed)
	}
	return packed
}

// double16 multiplies four packed elements by x.
func double16(v uint64) uint64 {
	const top = 0x8000800080008000
	return v&^top<<1 ^ v&top>>15*(poly16&0xffff)
}
