package tiano

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"testing"
)

// randomTokens returns tokens that use every kind of length and distance
// that v allows, over small and large alphabets.
func randomTokens(r *rand.Rand, v Variant) []token {
	window := 1 << 13
	if v == Tiano {
		window = 1 << 19
	}
	alphabet := []int{1, 2, 20, 256}[r.IntN(4)]
	tokens := []token{{lit: byte(r.IntN(alphabet))}}
	size := 1
	for range r.IntN(3000) {
		if r.IntN(3) > 0 {
			tokens = append(tokens, token{lit: byte(r.IntN(alphabet))})
			size++
			continue
		}
		length := 3 + r.IntN(1<<r.IntN(9))
		length = min(length, maxMatch)
		offset := 1 + r.IntN(min(size, window))
		if r.IntN(2) == 0 {
			offset = 1 + r.IntN(min(offset, 32))
		}
		tokens = append(tokens, token{length: length, offset: offset})
		size += length
	}
	return tokens
}

// TestDecode decodes what the encoder of the tests writes.
func TestDecode(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 300 {
		v := Variant(i % 2)
		tokens := randomTokens(r, v)
		want := expand(tokens)
		b := encode(tokens, len(want), 1+r.IntN(4000), v)
		if n, ok := Size(b); !ok || n != int64(len(want)) {
			t.Errorf("stream %d: expected a size of %d, got: %d, %t", i, len(want), n, ok)
		}
		// The bytes after the compressed data do not matter.
		got, err := Decode(append(b, 1, 2, 3), v, len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("stream %d: expected %d bytes, got: %d, %v", i, len(want), len(got), err)
		}
		if _, err := Decode(b, v, len(want)-1); !errors.Is(err, ErrLimit) {
			t.Errorf("stream %d: expected %v, got: %v", i, ErrLimit, err)
		}
	}
}

// TestText decodes a text whose matches the encoder found.
func TestText(t *testing.T) {
	t.Parallel()
	want, err := os.ReadFile("tiano.go")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, v := range []Variant{EFI, Tiano} {
		b := encode(tokenize(want, 1<<13), len(want), 5000, v)
		if len(b) > len(want)/2 {
			t.Errorf("expected less than half of %d bytes, got: %d", len(want), len(b))
		}
		got, err := Decode(b, v, len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("expected the text, got: %d bytes, %v", len(got), err)
		}
	}
}

// TestCorrupt holds the data that Decode refuses.
func TestCorrupt(t *testing.T) {
	t.Parallel()
	for name, b := range map[string][]byte{
		"no header":         {1, 0, 0, 0, 1, 0, 0},
		"cut":               {2, 0, 0, 0, 1, 0, 0, 0, 0},
		"match at 0":        encode([]token{{length: 3, offset: 1}}, 3, 1, EFI),
		"incomplete codes":  {4, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0x0C, 0x80},
		"a code of 17 bits": {8, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0x0F, 0xFF, 0xFF, 0xF0, 0, 0},
	} {
		if got, err := Decode(b, EFI, 1<<20); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: expected %v, got: %d bytes, %v", name, ErrCorrupt, len(got), err)
		}
	}
	// The output of 100 MB that a few bytes declare is not taken before the
	// data gives it.
	b := []byte{4, 0, 0, 0, 0, 0xE1, 0xF5, 0x05, 0, 1, 0x0C, 0x80}
	if got, err := Decode(b, Tiano, 1<<30); !errors.Is(err, ErrCorrupt) || cap(got) > 100 {
		t.Errorf("expected %v and no memory, got: %d bytes, %v", ErrCorrupt, cap(got), err)
	}
}

func FuzzDecode(f *testing.F) {
	r := rand.New(rand.NewPCG(3, 4))
	for i := range 6 {
		tokens := randomTokens(r, Variant(i%2))
		tokens = tokens[:min(len(tokens), 200)]
		f.Add(encode(tokens, len(expand(tokens)), 100, Variant(i%2)), i%2 == 1)
	}
	f.Fuzz(func(t *testing.T, b []byte, wide bool) {
		v := EFI
		if wide {
			v = Tiano
		}
		const limit = 1 << 16
		got, err := Decode(b, v, limit)
		if len(got) > limit {
			t.Fatalf("expected at most %d bytes, got: %d", limit, len(got))
		}
		if n, ok := Size(b); err == nil && (!ok || n != int64(len(got))) {
			t.Fatalf("expected %d bytes, got: %d", n, len(got))
		}
	})
}

func BenchmarkDecode(b *testing.B) {
	r := rand.New(rand.NewPCG(9, 9))
	want := make([]byte, 1<<20)
	for i := range want {
		want[i] = byte(r.IntN(r.IntN(255) + 1))
	}
	src := encode(tokenize(want, 1<<13), len(want), 20000, EFI)
	b.SetBytes(int64(len(want)))
	for b.Loop() {
		if _, err := Decode(src, EFI, len(want)); err != nil {
			b.Fatalf("expected no error, got: %v", err)
		}
	}
}
