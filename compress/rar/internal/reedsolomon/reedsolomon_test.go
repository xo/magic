package reedsolomon

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
)

func random(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

func TestField16(t *testing.T) {
	t.Parallel()
	// Shift and add, as the definition has it.
	mul := func(a, b uint16) uint16 {
		var product uint32
		for bit := 15; bit >= 0; bit-- {
			product <<= 1
			if product > 0xffff {
				product ^= poly16
			}
			if b>>bit&1 != 0 {
				product ^= uint32(a)
			}
		}
		return uint16(product)
	}
	rng := rand.New(rand.NewPCG(1, 1))
	for range 100000 {
		a, b := uint16(rng.Uint32()), uint16(rng.Uint32())
		if exp, got := mul(a, b), Mul16(a, b); got != exp {
			t.Fatalf("%d * %d: expected %d, got: %d", a, b, exp, got)
		}
	}
	for a := 1; a <= Order16; a++ {
		inverse, err := Inv16(uint16(a))
		if err != nil || Mul16(uint16(a), inverse) != 1 {
			t.Fatalf("expected an inverse of %d, got: %d and %v", a, inverse, err)
		}
	}
	if _, err := Inv16(0); !errors.Is(err, ErrSingular) {
		t.Errorf("expected %v, got: %v", ErrSingular, err)
	}
	if Mul16(0, 5) != 0 || Mul16(5, 0) != 0 {
		t.Errorf("expected zero, got another product")
	}
}

func TestCauchy16(t *testing.T) {
	t.Parallel()
	m, err := Cauchy16(3, nil, 2)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if m.Rows() != 2 || m.Cols() != 3 {
		t.Errorf("expected 2 rows and 3 columns, got: %d and %d", m.Rows(), m.Cols())
	}
	for row := range 2 {
		for col := range 3 {
			if exp, _ := Inv16(uint16((row + 3) ^ col)); m.At(row, col) != exp {
				t.Errorf("(%d, %d): expected %d, got: %d", row, col, exp, m.At(row, col))
			}
		}
	}
	for _, tt := range []struct {
		data  int
		rows  []int
		count int
	}{
		{0, nil, 1},
		{1, nil, 0},
		{1, []int{}, 5},
		{Order16, nil, 1},
		{Order16 - 1, nil, 2},
		{5, []int{-1}, 0},
		{5, []int{Order16 - 5}, 0},
	} {
		if _, err := Cauchy16(tt.data, tt.rows, tt.count); !errors.Is(err, ErrShards) {
			t.Errorf("%v: expected %v, got: %v", tt, ErrShards, err)
		}
	}
	if _, err := Cauchy16(Order16-1, nil, 1); err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
}

func TestInverseCauchy16(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(2, 2))
	for _, n := range []int{1, 2, 3, 10, 57, 200} {
		data := n + rng.IntN(1000)
		rows, cols := rng.Perm(3000)[:n], rng.Perm(data)[:n]
		m, err := Cauchy16(data, rows, 0)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		inverse, err := InverseCauchy16(data, rows, cols)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for i := range n {
			for j := range n {
				var sum, exp uint16
				for k := range n {
					sum ^= Mul16(inverse.At(i, k), m.At(k, cols[j]))
				}
				if i == j {
					exp = 1
				}
				if sum != exp {
					t.Fatalf("size %d (%d, %d): expected %d, got: %d", n, i, j, exp, sum)
				}
			}
		}
	}
	for _, tt := range []struct {
		data       int
		rows, cols []int
		err        error
	}{
		{5, nil, nil, ErrShards},
		{5, []int{1}, []int{1, 2}, ErrShards},
		{5, []int{1}, []int{5}, ErrShards},
		{5, []int{Order16 - 5}, []int{1}, ErrShards},
		{5, []int{1, 1}, []int{1, 2}, ErrSingular},
		{5, []int{1, 2}, []int{1, 1}, ErrSingular},
	} {
		if _, err := InverseCauchy16(tt.data, tt.rows, tt.cols); !errors.Is(err, tt.err) {
			t.Errorf("%v: expected %v, got: %v", tt, tt.err, err)
		}
	}
}

func TestSum16(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(3, 3))
	for range 300 {
		cols, rows, width := 1+rng.IntN(11), 1+rng.IntN(11), 2*rng.IntN(40)
		m, err := Cauchy16(cols, nil, rows)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		inputs := make([][]byte, cols)
		for i := range inputs {
			inputs[i] = random(rng, width)
			if rng.IntN(4) == 0 {
				inputs[i] = inputs[i][:rng.IntN(width+1)]
			}
		}
		s := NewSum16(m, width+2*rng.IntN(3))
		s.Add(0, inputs...)
		s.Reset(width)
		for col := 0; col < cols; {
			n := 1 + rng.IntN(cols-col)
			s.Add(col, inputs[col:col+n]...)
			col += n
		}
		for row := range rows {
			exp := make([]byte, width)
			for col, input := range inputs {
				padded := make([]byte, width)
				copy(padded, input)
				for at := 0; at < width; at += 2 {
					p := Mul16(m.At(row, col), uint16(padded[at])|uint16(padded[at+1])<<8)
					exp[at] ^= byte(p)
					exp[at+1] ^= byte(p >> 8)
				}
			}
			got := make([]byte, rng.IntN(width+1))
			if s.Row(row, got); !bytes.Equal(got, exp[:len(got)]) {
				t.Fatalf("row %d of %d, %d inputs, width %d: expected %x, got: %x", row, rows, cols, width, exp, got)
			}
		}
	}
}

func TestSum8(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(4, 4))
	for range 300 {
		cols, rows, width := 1+rng.IntN(30), 1+rng.IntN(20), rng.IntN(60)
		m := NewMatrix8(rows, cols)
		for i := range m.cells {
			m.cells[i] = byte(rng.Uint32())
		}
		inputs := make([][]byte, cols)
		for i := range inputs {
			inputs[i] = random(rng, width)
			if rng.IntN(4) == 0 {
				inputs[i] = inputs[i][:rng.IntN(width+1)]
			}
		}
		s := NewSum8(m, width+rng.IntN(3))
		s.Add(0, inputs...)
		s.Reset(width)
		for col := 0; col < cols; {
			n := 1 + rng.IntN(cols-col)
			s.Add(col, inputs[col:col+n]...)
			col += n
		}
		for row := range rows {
			exp, got := make([]byte, width), make([]byte, width)
			for col, input := range inputs {
				for at, b := range input {
					exp[at] ^= Mul8(m.At(row, col), b)
				}
			}
			if s.Row(row, got); !bytes.Equal(got, exp) {
				t.Fatalf("row %d of %d, %d inputs, width %d: expected %x, got: %x", row, rows, cols, width, exp, got)
			}
		}
	}
}

func TestCoder8(t *testing.T) {
	t.Parallel()
	c, err := NewCoder8(11)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	// The generator of unrar for 11 parity symbols.
	if exp := []byte{97, 180, 203, 151, 195, 196, 219, 7, 113, 50, 69}; !bytes.Equal(c.generator, exp) {
		t.Errorf("expected %v, got: %v", exp, c.generator)
	}
	full := make([]byte, 253)
	for i := range full {
		full[i] = byte(i) ^ 0x5a
	}
	for _, tt := range []struct {
		data     []byte
		parity   string
		erasures []int
	}{
		{[]byte("rar recovery data"), "279dfac1", []int{3}},
		{[]byte("rar3-rs8"), "ef1d345ca4", []int{1, 7, 10}},
		// The last symbol of a codeword of full length.
		{full, "1e6c", []int{0, 254}},
	} {
		c, err := NewCoder8(len(tt.parity) / 2)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		parity := c.Encode(tt.data)
		if got := hex.EncodeToString(parity); got != tt.parity {
			t.Errorf("expected %s, got: %s", tt.parity, got)
		}
		m, err := c.Matrix(len(tt.data))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		s := NewSum8(m, 1)
		for i := range tt.data {
			s.Add(i, tt.data[i:i+1])
		}
		for i := range parity {
			if byte(s.acc[i/8]>>(i%8*8)) != parity[i] {
				t.Errorf("expected the matrix to give the parity, got another")
			}
		}
		word := append(bytes.Clone(tt.data), parity...)
		bad := bytes.Clone(word)
		for _, i := range tt.erasures {
			bad[i] ^= 0xa5
		}
		if err := c.Correct(bad, tt.erasures); err != nil || !bytes.Equal(bad, word) {
			t.Errorf("expected %x, got: %x and %v", word, bad, err)
		}
	}
}

func TestCoder8Errors(t *testing.T) {
	t.Parallel()
	for _, parity := range []int{-1, 0, 256} {
		if _, err := NewCoder8(parity); !errors.Is(err, ErrParity) {
			t.Errorf("expected %v, got: %v", ErrParity, err)
		}
	}
	for _, tt := range []struct {
		parity, size int
		erasures     []int
		err          error
	}{
		{1, 0, nil, ErrCodeword},
		{1, 256, nil, ErrCodeword},
		{1, 2, []int{2}, ErrCodeword},
		{1, 2, []int{-1}, ErrCodeword},
		{1, 2, nil, ErrDecode},
		{2, 5, []int{0, 1, 2}, ErrErasures},
		{2, 5, []int{3, 3}, ErrDecode},
	} {
		c, err := NewCoder8(tt.parity)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		word := make([]byte, tt.size)
		if tt.size > 0 {
			word[0] = 1
		}
		if err := c.Correct(word, tt.erasures); !errors.Is(err, tt.err) {
			t.Errorf("%v: expected %v, got: %v", tt, tt.err, err)
		}
		if err := c.Correct(make([]byte, 2), nil); err != nil {
			t.Errorf("expected no error for a valid codeword, got: %v", err)
		}
	}
	c, _ := NewCoder8(5)
	for _, data := range []int{0, 251} {
		if _, err := c.Matrix(data); !errors.Is(err, ErrCodeword) {
			t.Errorf("expected %v, got: %v", ErrCodeword, err)
		}
	}
}

func BenchmarkSum16(b *testing.B) {
	const width = 64 << 10
	input := random(rand.New(rand.NewPCG(5, 5)), width)
	for _, rows := range []int{1, 6, 20, 200} {
		b.Run(fmt.Sprint(rows), func(b *testing.B) {
			m, _ := Cauchy16(200, nil, rows)
			s := NewSum16(m, width)
			b.SetBytes(4 * width)
			for b.Loop() {
				s.Add(3, input, input, input, input)
			}
		})
	}
}

func BenchmarkSum8(b *testing.B) {
	const width = 64 << 10
	input := random(rand.New(rand.NewPCG(5, 5)), width)
	for _, rows := range []int{1, 3, 20} {
		b.Run(fmt.Sprint(rows), func(b *testing.B) {
			c, _ := NewCoder8(rows)
			m, _ := c.Matrix(50)
			s := NewSum8(m, width)
			b.SetBytes(8 * width)
			for b.Loop() {
				s.Add(3, input, input, input, input, input, input, input, input)
			}
		})
	}
}

func BenchmarkInverseCauchy16(b *testing.B) {
	rows, cols := make([]int, 200), make([]int, 200)
	for i := range rows {
		rows[i], cols[i] = i, i
	}
	for b.Loop() {
		_, _ = InverseCauchy16(200, rows, cols)
	}
}
