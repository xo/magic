package pack50

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"

	"github.com/xo/magic/compress/rar/internal/codec"
	"github.com/xo/magic/compress/rar/internal/gang"
)

// source makes the bytes of the samples. It gives the same ones on each
// machine.
type source uint64

func (s *source) next(n int) int {
	*s = *s*6364136223846793005 + 1442695040888963407
	return int(uint64(*s) >> 33 % uint64(n))
}

func (s *source) noise(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(s.next(256))
	}
	return b
}

// text makes words of a small language, some of them often.
func (s *source) text(n int) []byte {
	words := make([][]byte, 600)
	for i := range words {
		w := make([]byte, 2+s.next(9))
		for j := range w {
			w[j] = "etaoinshrdlucmfwypvbgk"[min(s.next(22), s.next(22))]
		}
		words[i] = w
	}
	var b []byte
	for len(b) < n {
		b = append(b, words[min(s.next(600), s.next(600))]...)
		b = append(b, " \n,."[max(0, s.next(30)-26)])
	}
	return b[:n]
}

// code makes something like x86 code, with calls of a few functions.
func (s *source) code(n int) []byte {
	targets := make([]int, 40)
	for i := range targets {
		targets[i] = s.next(n)
	}
	ops := []string{"\x55\x48\x89\xe5", "\x48\x8b\x45", "\x89\xc7", "\x48\x83\xec", "\xc3\x90", "\x0f\xb6", "\x85\xc0\x74"}
	var b []byte
	for len(b) < n {
		for range 1 + s.next(5) {
			b = append(b, ops[s.next(len(ops))]...)
			b = append(b, byte(s.next(1+s.next(255))))
		}
		op := byte(0xe8)
		if s.next(5) == 0 {
			op = 0xe9
		}
		b = append(b, op)
		b = binary.LittleEndian.AppendUint32(b, uint32(targets[s.next(40)]-len(b)-4))
	}
	return b[:n]
}

// wave makes 16-bit samples of sound in two channels.
func (s *source) wave(n int) []byte {
	var b []byte
	x := [2]int{}
	for i := 0; len(b) < n; i++ {
		x[i&1] += s.next(601) - 300 - x[i&1]/64
		b = binary.LittleEndian.AppendUint16(b, uint16(x[i&1]))
	}
	return b[:n]
}

// table makes records with fields that grow.
func (s *source) table(n, stride int) []byte {
	var b []byte
	v := s.next(1 << 30)
	for len(b) < n {
		v += 1 + s.next(50)
		rec := make([]byte, stride)
		binary.LittleEndian.PutUint32(rec, uint32(v))
		binary.LittleEndian.PutUint32(rec[4:], uint32(v)*8)
		b = append(b, rec...)
	}
	return b[:n]
}

func join(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// smallSamples gives members of up to 200 KB.
func smallSamples() [][]byte {
	s := source(1)
	return [][]byte{
		nil,
		[]byte("x"),
		s.text(100),
		s.text(65537),
		s.code(150000),
		s.wave(100001),
		s.noise(70000),
		nil,
		make([]byte, 200000),
		join(s.text(40000), s.table(30000, 16), s.code(60000), s.table(9000, 24), s.noise(5000)),
		bytes.Repeat(s.noise(3000), 30),
	}
}

// largeSamples gives members that the samples of the store rule judge.
func largeSamples() [][]byte {
	s := source(2)
	return [][]byte{
		s.noise(1 << 20),
		join(s.noise(1100000), s.text(200000)),
		join(s.text(700000), s.code(800000)),
	}
}

// longSamples gives a member that is coded in runs.
func longSamples() [][]byte {
	s := source(3)
	return [][]byte{join(s.text(1500000), s.code(1500000), bytes.Repeat(s.text(50000), 20), s.wave(300000), s.text(20000))}
}

type packed struct {
	data   [][]byte
	result []Result
}

func (p *packed) Write(i int, b []byte) error {
	p.data[i] = append(p.data[i], b...)
	return nil
}

func (p *packed) Close(i int, r Result) error {
	p.result[i] = r
	return nil
}

func pack(o Options, members [][]byte) (*Packer, *packed, error) {
	sizes := make([]int64, len(members))
	for i, m := range members {
		sizes[i] = int64(len(m))
	}
	k, err := New(o, sizes)
	if err != nil {
		return nil, nil, err
	}
	p := &packed{data: make([][]byte, len(members)), result: make([]Result, len(members))}
	return k, p, k.Pack(func(i int) (io.Reader, error) {
		return bytes.NewReader(members[i]), nil
	}, p)
}

// sum gives a hash of the packed members and of their headers.
func (p *packed) sum() string {
	h := sha256.New()
	for i, r := range p.result {
		_, _ = fmt.Fprintf(h, "%#x %t\n", r.Info, r.Store)
		if !r.Store {
			h.Write(p.data[i])
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)[:8])
}

// check decodes the members.
func (p *packed) check(t *testing.T, k *Packer, members [][]byte) {
	t.Helper()
	var d codec.Decoder50
	for i, m := range members {
		r := p.result[i]
		if r.Store {
			continue
		}
		if r.Packed != int64(len(p.data[i])) {
			t.Errorf("member %d: expected %d packed bytes, got: %d", i, len(p.data[i]), r.Packed)
		}
		if uint64(r.Packed) > PackedMost(int64(len(m))) {
			t.Errorf("member %d: expected at most %d bytes, got: %d", i, PackedMost(int64(len(m))), r.Packed)
		}
		if err := d.Reset(bytes.NewReader(p.data[i]), codec.Params50{
			Size: int64(len(m)), Dict: k.Dict(), V7: k.V7(), Solid: r.Info&0x40 != 0,
		}); err != nil {
			t.Fatalf("member %d: expected no error, got: %v", i, err)
		}
		got, err := io.ReadAll(&d)
		if err != nil {
			t.Errorf("member %d: expected no error, got: %v", i, err)
		} else if !bytes.Equal(got, m) {
			t.Errorf("member %d: expected the %d bytes of the member, got: %d others", i, len(m), len(got))
		}
	}
}

// The sums are of the archives that rars writes with one thread.
func TestPackMatchesRars(t *testing.T) {
	t.Parallel()
	for _, test := range goldens {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			members := test.members()
			if raced && (test.options.Level > 3 || len(members[0]) != 0) {
				t.Skip("the race detector is slow")
			}
			for _, n := range []int{1, 3} {
				if n == 1 && raced {
					continue // The race detector needs only the goroutines.
				}
				test.options.Gang = gang.New(n)
				k, p, err := pack(test.options, members)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if got := p.sum(); got != test.sum {
					t.Errorf("%d goroutines: expected %s, got: %s", n, test.sum, got)
				}
				p.check(t, k, members)
			}
		})
	}
}

func TestNamedFilterRange(t *testing.T) {
	t.Parallel()
	members := smallSamples()[4:6]
	for _, f := range []Filter{
		{Kind: E8, Start: 100, End: 70000},
		{Kind: Delta, Channels: 4, Start: 65536, End: 100001},
	} {
		o := Options{Level: 3, Search: Named, Filter: f}
		k, p, err := pack(o, members)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		p.check(t, k, members)
		f.End = 100002
		if _, _, err := pack(Options{Level: 3, Search: Named, Filter: f}, members); !errors.Is(err, errRange) {
			t.Errorf("expected %v, got: %v", errRange, err)
		}
	}
}

func TestOptions(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		options Options
		sizes   []int64
		dict    int64
		v7      bool
		err     error
	}{
		{"small", Options{Level: 3}, []int64{1000, 131071}, 128 << 10, false, nil},
		{"fitted", Options{Level: 3}, []int64{131072}, 256 << 10, false, nil},
		{"solid", Options{Level: 3, Solid: true}, []int64{131071, 1}, 256 << 10, false, nil},
		{"level 2", Options{Level: 2}, []int64{1 << 40}, 1 << 20, false, nil},
		{"level 4", Options{Level: 4}, []int64{1 << 40}, 4 << 20, false, nil},
		{"level 5", Options{Level: 5, V7: true}, []int64{1 << 40}, 16 << 20, false, nil},
		{"stored", Options{}, []int64{1 << 40}, 128 << 10, false, nil},
		{"level 6", Options{Level: 6}, nil, 0, false, errLevel},
		{"named", Options{Level: 3, Dict: 64 << 20}, nil, 64 << 20, false, nil},
		{"fraction", Options{Level: 3, Dict: 132 << 10}, nil, 0, false, errDict},
		{"fraction of RAR 7", Options{Level: 3, Dict: 132 << 10, V7: true}, nil, 132 << 10, true, nil},
		{"too fine", Options{Level: 3, Dict: 65<<20 + 4096, V7: true}, nil, 0, false, errDict},
		{"too small", Options{Level: 3, Dict: 64 << 10, V7: true}, nil, 0, false, errDict},
		{"solid filter", Options{Level: 3, Solid: true, Search: Named, Filter: Filter{Kind: E8}}, nil, 0, false, errSolid},
		{"solid store", Options{Solid: true}, []int64{1 << 20}, 128 << 10, false, nil},
		{"channels", Options{Level: 3, Search: Named, Filter: Filter{Kind: Delta, Channels: 33}}, nil, 0, false, errChannels},
		{"search", Options{Level: 3, Search: 9}, nil, 0, false, errSearch},
		{"size", Options{Level: 3}, []int64{-1}, 0, false, errSize},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			k, err := New(test.options, test.sizes)
			if !errors.Is(err, test.err) {
				t.Fatalf("expected %v, got: %v", test.err, err)
			}
			if err != nil {
				return
			}
			if k.Dict() != test.dict || k.V7() != test.v7 {
				t.Errorf("expected %d %t, got: %d %t", test.dict, test.v7, k.Dict(), k.V7())
			}
		})
	}
}

func TestMemberChanged(t *testing.T) {
	t.Parallel()
	for _, o := range []Options{{Level: 1}, {Level: 3}, {Level: 3, Solid: true}} {
		for _, size := range []int64{99, 101} {
			k, err := New(o, []int64{size})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			err = k.Pack(func(int) (io.Reader, error) {
				return bytes.NewReader(make([]byte, 100)), nil
			}, &packed{data: make([][]byte, 1), result: make([]Result, 1)})
			if !errors.Is(err, errChanged) {
				t.Errorf("expected %v, got: %v", errChanged, err)
			}
		}
	}
}

// The gain of the filter must not depend on the floats of a machine, so the
// logarithm has none.
func TestFixedLog2(t *testing.T) {
	t.Parallel()
	for v := uint64(1); v < 1<<40; v += v/3 + 1 {
		exp := math.Log2(float64(v))
		if got := float64(fixedLog2(v)) / (1 << logBits); math.Abs(got-exp) > 1e-4 {
			t.Errorf("expected %v, got: %v", exp, got)
		}
	}
	var counts [256]uint32
	total := uint64(0)
	for i := range counts {
		counts[i] = uint32(i * i / 3)
		total += uint64(counts[i])
	}
	// rars has this value in its tests.
	if exp, got := uint64(13_665_217), entropyBits(&counts, total); got != exp {
		t.Errorf("expected %d, got: %d", exp, got)
	}
}

func TestNear(t *testing.T) {
	t.Parallel()
	s := source(7)
	for range 2000 {
		a, b := s.noise(19), s.noise(24)
		exp := 0
		for i := range a {
			if s.next(2) == 0 {
				b[i] = a[i] + byte(s.next(9)) - 4
			}
			if d := a[i] - b[i] + 2; d <= 4 {
				exp++
			}
		}
		if got := near(a, b); got != exp {
			t.Fatalf("expected %d, got: %d", exp, got)
		}
	}
}

func FuzzPack(f *testing.F) {
	s := source(11)
	f.Add(s.text(300), uint8(3))
	f.Add(s.code(2000), uint8(16+4))
	f.Add(s.table(3000, 12), uint8(8+5))
	f.Fuzz(func(t *testing.T, data []byte, how uint8) {
		if len(data) > 1<<17 {
			return
		}
		o := Options{Level: int(how&7) % 6, Solid: how&8 != 0}
		if how&16 != 0 {
			o.V7, o.Dict = true, 132<<10
		}
		if how&32 != 0 && !o.Solid {
			o.Search, o.Filter = Named, Filter{Kind: Kind(how >> 6), Channels: 1 + int(how>>6)}
		}
		members := [][]byte{data[:len(data)/3], data[len(data)/3:]}
		k, p, err := pack(o, members)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		p.check(t, k, members)
	})
}
