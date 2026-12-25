package arj

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "write the files of testdata again")

// samples are the data that the tests pack.
func samples() map[string][]byte {
	rng := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 70000)
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	words := []string{"the ", "walker ", "reads ", "an archive ", "of ARJ, ", "and ", "writes ", "its files.\n"}
	var text []byte
	for len(text) < 60000 {
		text = append(text, words[rng.IntN(len(words))]...)
	}
	// Values that halve in frequency make the longest codes.
	deep := make([]byte, 0, 1<<17)
	for i := range 17 {
		deep = append(deep, bytes.Repeat([]byte{byte(i * 3)}, 1<<i)...)
	}
	rng.Shuffle(len(deep), func(i, j int) { deep[i], deep[j] = deep[j], deep[i] })
	return map[string][]byte{
		"empty": nil,
		"one":   []byte("a"),
		"run":   bytes.Repeat([]byte("a"), 5000),
		"pair":  bytes.Repeat([]byte("ab"), 700),
		"noise": noise,
		"text":  text,
		"deep":  deep,
		"far":   append(append([]byte("a match from far back"), noise[:15000]...), "a match from far back"...),
	}
}

// TestReader packs data with each kind of method, in blocks of several sizes,
// and reads it again.
func TestReader(t *testing.T) {
	t.Parallel()
	for name, data := range samples() {
		for _, method := range []int{1, 2, 3, 4} {
			for _, block := range []int{1, 100, 16384, 65535} {
				if block == 1 && len(data) > 5000 {
					continue
				}
				src := encode(data, method, block)
				r, err := NewReader(bytes.NewReader(src), method, int64(len(data)))
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				got, err := io.ReadAll(r)
				if err != nil {
					t.Errorf("%s, method %d, block %d: expected no error, got: %v", name, method, block, err)
				}
				if !bytes.Equal(got, data) {
					t.Errorf("%s, method %d, block %d: expected %d bytes of data, got: %d other bytes", name, method, block, len(data), len(got))
				}
			}
		}
	}
}

// TestSamples reads the files in testdata, which the encoder of the tests
// wrote. The tests of the walker put them in archives, and compare them with
// binwalk-ng.
func TestSamples(t *testing.T) {
	t.Parallel()
	data := samples()["text"][:12000]
	for _, method := range []int{1, 4} {
		p := filepath.Join("testdata", fmt.Sprintf("text.m%d", method))
		if *update {
			if err := os.WriteFile(p, encode(data, method, 1000), 0o644); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		r, err := NewReader(bytes.NewReader(src), method, int64(len(data)))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: expected %d bytes and no error, got: %d bytes, %v", p, len(data), len(got), err)
		}
	}
}

// TestReaderErrors checks the error of each fault, and that the bytes before
// it come first.
func TestReaderErrors(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		src    string // in hexadecimal
		method int
		size   int64
		out    string
		err    error
	}{
		{"no data", "", 1, 1, "", io.ErrUnexpectedEOF},
		{"no data of method 4", "", 4, 1, "", io.ErrUnexpectedEOF},
		{"a match before the first byte", "8000", 4, 3, "", ErrCorrupt},
		// The tests of unarc-rs: the byte A, and a match of 3 bytes.
		{"a match in itself", "20c000", 4, 4, "AAAA", nil},
		{"a match after the end", "20c000", 4, 3, "A", ErrCorrupt},
		{"a literal that is cut", "00", 4, 1, "", io.ErrUnexpectedEOF},
		{"a table of 31 codes", "0001f8", 1, 1, "", ErrCorrupt},
		{"a table with too few codes", "00011200", 1, 1, "", ErrCorrupt},
		{"an offset of 31 bits", "0002" + "000010007c", 1, 9, "", ErrCorrupt},
	} {
		src, err := hex.DecodeString(tt.src)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		r, err := NewReader(bytes.NewReader(src), tt.method, tt.size)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		got, err := io.ReadAll(r)
		if string(got) != tt.out || !errors.Is(err, tt.err) {
			t.Errorf("%s: expected %q and the error %v, got: %q and %v", tt.name, tt.out, tt.err, got, err)
		}
		if n, again := r.Read(make([]byte, 1)); n != 0 || again == nil {
			t.Errorf("%s: expected the error again, got: %d bytes, %v", tt.name, n, again)
		}
	}
	for _, method := range []int{-1, 0, 5, 8} {
		if _, err := NewReader(bytes.NewReader(nil), method, 1); !errors.Is(err, ErrMethod) {
			t.Errorf("method %d: expected %v, got: %v", method, ErrMethod, err)
		}
	}
}

// FuzzReader reads hostile data. It fails on a panic, and on more bytes than
// the size.
func FuzzReader(f *testing.F) {
	for _, data := range samples() {
		data = data[:min(len(data), 2000)]
		for _, method := range []int{1, 4} {
			f.Add(encode(data, method, 300), byte(method), len(data))
		}
	}
	f.Fuzz(func(t *testing.T, src []byte, method byte, size int) {
		r, err := NewReader(bytes.NewReader(src), 1+int(method%4), int64(size))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		n, err := io.Copy(io.Discard, io.LimitReader(r, 1<<20))
		if n > max(int64(size), 0) {
			t.Errorf("expected at most %d bytes, got: %d", size, n)
		}
		if err == nil && n < min(int64(size), 1<<20) {
			t.Errorf("expected %d bytes, got: %d and no error", size, n)
		}
	})
}

// BenchmarkReader measures methods 1 and 4.
func BenchmarkReader(b *testing.B) {
	data := samples()["text"]
	for _, method := range []int{1, 4} {
		src := encode(data, method, 16384)
		b.Run(fmt.Sprintf("method%d", method), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				r, err := NewReader(bytes.NewReader(src), method, int64(len(data)))
				if err != nil {
					b.Fatal(err)
				}
				if _, err := io.Copy(io.Discard, r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
