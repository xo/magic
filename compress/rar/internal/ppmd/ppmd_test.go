package ppmd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"testing"

	"github.com/xo/magic/compress/rar/internal/codec"
)

// random is a small generator, so that the golden values do not depend on the
// one of the standard library.
type random uint32

func (r *random) next(n int) int {
	v := uint32(*r)
	v ^= v << 13
	v ^= v >> 17
	v ^= v << 5
	*r = random(v)
	return int(v>>1) % n
}

// sample makes data of one of five kinds: random, words, runs, a slope, and
// a few symbols.
func sample(r *random, kind, n int) []byte {
	words := bytes.Fields([]byte("the quick brown fox jumps over a lazy dog while rain falls on archive windows"))
	b := make([]byte, 0, n+16)
	for len(b) < n {
		switch kind {
		case 0:
			b = append(b, byte(r.next(256)))
		case 1:
			b = append(append(b, words[r.next(len(words))]...), ' ')
		case 2:
			b = append(b, bytes.Repeat([]byte{byte(r.next(256))}, 1+r.next(400))...)
		case 3:
			b = append(b, byte(len(b)/16+r.next(5)))
		default:
			b = append(b, byte(r.next(3)*r.next(3)))
		}
	}
	return b[:n]
}

// The operations of a script, which the oracle reads too.
const (
	opLiterals = iota
	opRepeat
	opMatch
	opClone
	opFinish
	opFinishBlock
	opTake
	opFilter
)

// script makes the operations of a test.
func script(r *random, size int) []byte {
	var ops []byte
	literals := func(n int) {
		ops = binary.LittleEndian.AppendUint32(append(ops, opLiterals), uint32(n))
		ops = append(ops, sample(r, r.next(5), n)...)
	}
	for range 8 {
		literals(r.next(size))
		switch op := byte(1 + r.next(7)); op {
		case opRepeat:
			ops = append(ops, op, byte(r.next(256)))
		case opMatch:
			ops = binary.LittleEndian.AppendUint32(append(ops, op), uint32(2+r.next(1<<24)))
			ops = append(ops, byte(r.next(256)))
		case opFilter:
			ops = append(append(ops, op, 9), sample(r, 0, 9)...)
		default:
			ops = append(ops, op)
		}
	}
	literals(r.next(size))
	return ops
}

// run gives the output of a script.
func run(t testing.TB, order, memory int, esc byte, ops []byte) []byte {
	t.Helper()
	noError := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	e, err := NewEncoder(order, esc, memory)
	noError(err)
	var out []byte
	for i := 0; i < len(ops); {
		op := ops[i]
		i++
		switch op {
		case opLiterals:
			n := int(binary.LittleEndian.Uint32(ops[i:]))
			i += 4
			for _, c := range ops[i : i+n] {
				noError(e.EncodeLiteral(c))
			}
			i += n
		case opRepeat:
			noError(e.EncodeRepeatOffsetOne(int(ops[i]) + 4))
			i++
		case opMatch:
			noError(e.EncodeMatch(int(binary.LittleEndian.Uint32(ops[i:])), int(ops[i+4])+32))
			i += 5
		case opClone:
			old := e
			e = e.Clone()
			// The clone must not see this.
			noError(old.EncodeLiteral('x'))
		case opFinish, opFinishBlock:
			finish := e.Finish
			if op == opFinishBlock {
				finish = e.FinishBlock
			}
			b, m, err := finish()
			noError(err)
			out = append(out, b...)
			e = ContinueEncoder(m, esc)
		case opTake:
			out = append(out, e.TakeOutput()...)
		case opFilter:
			n := int(ops[i])
			noError(e.EncodeFilter(ops[i+1 : i+1+n]))
			i += 1 + n
		}
	}
	b, _, err := e.Finish()
	noError(err)
	return append(out, b...)
}

// golden holds the CRC-32 of the output of rars for a script.
var golden = []struct {
	seed   uint32
	order  int
	memory int
	esc    byte
	size   int
	exp    uint32
}{
	{1, 2, 1, 2, 3000, 0x4a726d5f},
	{2, 4, 1, 2, 30000, 0xda67e07e},
	{3, 6, 25, 0, 30000, 0x46251970},
	{4, 16, 1, 255, 20000, 0x63cddd60},
	{5, 64, 1, 2, 60000, 0xebbfb21a},
	{6, 8, 3, 32, 20000, 0xce7896b6},
	{7, 64, 256, 2, 30000, 0x9e669332},
}

func TestEncoderMatchesRars(t *testing.T) {
	t.Parallel()
	for _, tt := range golden {
		r := random(tt.seed)
		out := run(t, tt.order, tt.memory, tt.esc, script(&r, tt.size))
		if got := crc32.ChecksumIEEE(out); got != tt.exp {
			t.Errorf("seed %d: expected %#08x, got: %#08x of %d bytes", tt.seed, tt.exp, got, len(out))
		}
	}
}

// block writes data as one block, with its head.
func block(t testing.TB, order, memory int, esc byte, data []byte) []byte {
	t.Helper()
	e, err := NewEncoder(order, esc, memory)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, c := range data {
		if err := e.EncodeLiteral(c); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	out, _, err := e.Finish()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	field := order - 1
	if order > 16 {
		field = 16 + (order-16)/3 - 1
	}
	return append([]byte{0x80 | 0x40 | 0x20 | byte(field), byte(memory - 1), esc}, out...)
}

// decodeBlock reads literals up to the end of the member.
func decodeBlock(m *Model, b []byte, most int) ([]byte, error) {
	in := bytes.NewReader(b)
	first, err := in.ReadByte()
	if err != nil {
		return nil, err //nolint:wrapcheck // the test gives the error as it is
	}
	esc := byte(2)
	if err := m.Init(first, in, &esc); err != nil {
		return nil, err
	}
	var out []byte
	for len(out) < most {
		c, err := m.Decode(in)
		if err != nil {
			return out, err
		}
		if c == esc {
			if c, err = m.Decode(in); err != nil {
				return out, err
			}
			if c != 1 {
				return out, nil
			}
			c = esc
		}
		out = append(out, c)
	}
	return out, nil
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	var m Model
	r := random(9)
	for _, order := range []int{2, 5, 16, 64} {
		for kind := range 5 {
			for _, n := range []int{0, 1, 300, 20000} {
				data := sample(&r, kind, n)
				got, err := decodeBlock(&m, block(t, order, 1, 2, data), n+1)
				if err != nil {
					t.Fatalf("order %d, kind %d, %d bytes: expected no error, got: %v", order, kind, n, err)
				}
				if !bytes.Equal(got, data) {
					t.Errorf("order %d, kind %d: expected the %d bytes, got: %d others", order, kind, n, len(got))
				}
			}
		}
	}
}

func TestModelLimits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		order, memory int
		ok            bool
	}{
		{MinOrder, MinMemoryMB, true},
		{MaxOrder, MaxMemoryMB, true},
		{MinOrder - 1, 1, false},
		{MaxOrder + 1, 1, false},
		{2, MinMemoryMB - 1, false},
		{2, MaxMemoryMB + 1, false},
	}
	for _, tt := range tests {
		if _, err := New(tt.order, tt.memory); (err == nil) != tt.ok {
			t.Errorf("order %d, %d MiB: expected success %t, got: %v", tt.order, tt.memory, tt.ok, err)
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	t.Parallel()
	var m Model
	esc := byte(2)
	if _, err := m.Decode(bytes.NewReader(nil)); !errors.Is(err, codec.ErrCorrupt) {
		t.Errorf("expected %v with no model, got: %v", codec.ErrCorrupt, err)
	}
	// A head that goes on with a model that does not exist.
	if err := m.Init(0x80, bytes.NewReader(make([]byte, 9)), &esc); !errors.Is(err, codec.ErrCorrupt) {
		t.Errorf("expected %v, got: %v", codec.ErrCorrupt, err)
	}
	r := random(3)
	b := block(t, 8, 1, 2, sample(&r, 1, 1000))
	if _, err := decodeBlock(&m, b[:len(b)/2], 1000); !errors.Is(err, io.EOF) {
		t.Errorf("expected %v, got: %v", io.EOF, err)
	}
	if _, err := m.Decode(bytes.NewReader(b)); !errors.Is(err, codec.ErrCorrupt) {
		t.Errorf("expected %v after an error, got: %v", codec.ErrCorrupt, err)
	}
}

// TestMemoryGrows makes sure that a small block that declares 256 MiB costs
// only what it uses.
func TestMemoryGrows(t *testing.T) {
	t.Parallel()
	r := random(4)
	data := sample(&r, 0, 4096)
	var m Model
	if _, err := decodeBlock(&m, block(t, 64, 256, 2, data), len(data)); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	pages := map[*chunk]bool{}
	for _, c := range m.chunks {
		if c != nil {
			pages[c] = true
		}
	}
	if got := len(pages) * chunkSize; got > 8<<20 {
		t.Errorf("expected at most 8 MiB, got: %d bytes", got)
	}
}

func FuzzDecode(f *testing.F) {
	r := random(5)
	for kind := range 5 {
		f.Add(block(f, 2+kind*7, 1, 2, sample(&r, kind, 500)))
	}
	f.Add(block(f, 64, 256, 2, sample(&r, 1, 500)))
	f.Fuzz(func(t *testing.T, b []byte) {
		var m Model
		_, err := decodeBlock(&m, b, 1<<16)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, codec.ErrCorrupt) {
			t.Errorf("expected %v or %v, got: %v", io.EOF, codec.ErrCorrupt, err)
		}
	})
}
