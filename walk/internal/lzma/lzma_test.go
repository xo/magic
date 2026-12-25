//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package lzma

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// read returns a file of testdata: data, data.lzma, data.xz, which has one
// block and CRC-32, or filters.xz, which has blocks of 2000 bytes, SHA-256,
// and the filters x86 and Delta before LZMA2. xz packed them.
func read(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	return b
}

// lzma2 returns the LZMA2 data of data.xz, and the byte of its dictionary.
func lzma2(tb testing.TB) ([]byte, byte) {
	tb.Helper()
	b := read(tb, "data.xz")
	size := (int(b[xzHeaderSize]) + 1) * 4
	h, ok := xzBlockHeader(b[xzHeaderSize : xzHeaderSize+size])
	if !ok {
		tb.Fatalf("expected %q, got: %q", "a header", "none")
	}
	return b[xzHeaderSize+size:], h.filters[0].props[0]
}

func TestDecode(t *testing.T) {
	t.Parallel()
	exp, b := read(t, "data"), read(t, "data.lzma")
	// The size in the header is not known, and a marker ends the data.
	for _, size := range []int64{0, 1, 2999, int64(len(exp)), int64(len(exp)) + 9} {
		var out bytes.Buffer
		if _, err := Decode(&out, b[13:], b[:5], size); err != nil {
			t.Errorf("size %d: expected no error, got: %v", size, err)
		}
		if want := exp[:min(size, int64(len(exp)))]; !bytes.Equal(out.Bytes(), want) {
			t.Errorf("size %d: expected %d bytes, got: %d other bytes", size, len(want), out.Len())
		}
	}
	for _, tt := range []struct {
		name string
		b    []byte
		n    int
		err  error
	}{
		{"cut", b[13 : 13+400], 1, io.ErrUnexpectedEOF},
		{"no data", nil, 0, io.ErrUnexpectedEOF},
		{"a first byte that is not 0", []byte{1, 0, 0, 0, 0, 0}, 0, ErrCorrupt},
		{"a match before the start", []byte{0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 0, nil},
	} {
		var out bytes.Buffer
		_, err := Decode(&out, tt.b, b[:5], int64(len(exp)))
		if err == nil || tt.err != nil && !errors.Is(err, tt.err) {
			t.Errorf("%s: expected the error %v, got: %v", tt.name, tt.err, err)
		}
		if out.Len() < tt.n || !bytes.HasPrefix(exp, out.Bytes()) {
			t.Errorf("%s: expected the first bytes of the data, got: %d bytes", tt.name, out.Len())
		}
	}
	for _, props := range [][]byte{nil, {225, 0, 0, 1, 0}, {93, 0, 0, 1}} {
		if _, err := Decode(io.Discard, b, props, 1); !errors.Is(err, ErrProps) {
			t.Errorf("properties %x: expected %v, got: %v", props, ErrProps, err)
		}
	}
}

// TestDecode2 holds what 7z does with a chunk that is cut or ends too early.
func TestDecode2(t *testing.T) {
	t.Parallel()
	exp := read(t, "data")
	b, dict := lzma2(t)
	run := func(b []byte, cut bool) ([]byte, error) {
		var out bytes.Buffer
		_, err := Decode2(&out, b, dict, int64(len(exp)), cut)
		return out.Bytes(), err
	}
	if got, err := run(b, false); err != nil || !bytes.Equal(got, exp) {
		t.Errorf("expected %d bytes and no error, got: %d bytes, %v", len(exp), len(got), err)
	}
	if got, err := run(b[:300], false); len(got) != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cut, 7-Zip: expected no bytes and %v, got: %d bytes, %v", io.ErrUnexpectedEOF, len(got), err)
	}
	if got, err := run(b[:300], true); len(got) == 0 || !bytes.HasPrefix(exp, got) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cut, xz: expected the first bytes and %v, got: %d bytes, %v", io.ErrUnexpectedEOF, len(got), err)
	}
	// A chunk of 256 bytes less than its data gives.
	short := slices.Clone(b)
	binary.BigEndian.PutUint16(short[1:], binary.BigEndian.Uint16(short[1:])-256)
	if got, err := run(short, false); len(got) != len(exp)-256 || !errors.Is(err, ErrCorrupt) {
		t.Errorf("short: expected %d bytes and %v, got: %d bytes, %v", len(exp)-256, ErrCorrupt, len(got), err)
	}
	for _, tt := range []struct {
		name string
		b    []byte
		out  string
		err  error
	}{
		{"copy", []byte{1, 0, 1, 'a', 'b', 2, 0, 0, 'c', 0}, "abc", nil},
		{"copy that is cut", []byte{1, 0, 9, 'a', 'b'}, "ab", io.ErrUnexpectedEOF},
		{"no dictionary", []byte{2, 0, 0, 'c', 0}, "", ErrCorrupt},
		{"no such chunk", []byte{1, 0, 0, 'c', 3}, "c", ErrCorrupt},
		{"no state", []byte{1, 0, 0, 'c', 0x80, 0, 0, 0, 4, 0, 0, 0, 0, 0}, "c", ErrCorrupt},
		{"no properties", []byte{1, 0, 0, 'c', 0xA0, 0, 0, 0, 4, 0, 0, 0, 0, 0}, "c", ErrCorrupt},
		{"bad properties", []byte{0xE0, 0, 0, 0, 4, 225, 0, 0, 0, 0, 0}, "", ErrProps},
		{"lc and lp over 4", []byte{0xE0, 0, 0, 0, 4, 13, 0, 0, 0, 0, 0}, "", ErrProps},
	} {
		if got, err := run(tt.b, true); string(got) != tt.out || !errors.Is(err, tt.err) {
			t.Errorf("%s: expected %q and %v, got: %q, %v", tt.name, tt.out, tt.err, got, err)
		}
	}
	if _, err := Decode2(io.Discard, b, 41, 1, false); !errors.Is(err, ErrProps) {
		t.Errorf("expected %v, got: %v", ErrProps, err)
	}
}

func TestDecodeXZ(t *testing.T) {
	t.Parallel()
	exp, plain, filters := read(t, "data"), read(t, "data.xz"), read(t, "filters.xz")
	if Filtered(plain) || !Filtered(filters) {
		t.Errorf("expected %q, got: %q", "false true", "another result")
	}
	flip := func(b []byte, at int) []byte {
		b = slices.Clone(b)
		b[at] ^= 1
		return b
	}
	twice := slices.Concat(exp, exp)
	for _, tt := range []struct {
		name string
		b    []byte
		exp  []byte
		ok   bool
	}{
		{"plain", plain, exp, true},
		{"filters", filters, exp, true},
		{"two streams", slices.Concat(filters, make([]byte, 8), plain), twice, true},
		{"bytes after a stream", append(slices.Clone(plain), 1), exp, false},
		{"footer", flip(plain, len(plain)-1), exp, false},
		{"index", flip(filters, len(filters)-16), exp, false},
		{"no footer", plain[:len(plain)-12], exp, false},
		// 7z looks for the next stream when it cannot open the first.
		{"first header", slices.Concat(flip(plain, 13), plain), exp, true},
		{"only header", flip(plain, 13), nil, false},
		{"nothing", nil, nil, false},
	} {
		var out bytes.Buffer
		err := DecodeXZ(&out, tt.b)
		if (err == nil) != tt.ok || !bytes.Equal(out.Bytes(), tt.exp) {
			t.Errorf("%s: expected %d bytes and the result %t, got: %d bytes, %v", tt.name, len(tt.exp), tt.ok, out.Len(), err)
		}
	}
	// A block with a wrong check stays, and 7z stops after it.
	h := (int(filters[xzHeaderSize]) + 1) * 4
	block, ok := xzBlockHeader(filters[xzHeaderSize : xzHeaderSize+h])
	if !ok {
		t.Fatalf("expected %q, got: %q", "a header", "none")
	}
	n, _, err := block.decode(io.Discard, filters[xzHeaderSize+h:], filters[7])
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var out bytes.Buffer
	if err := DecodeXZ(&out, flip(filters, xzHeaderSize+h+n-1)); !errors.Is(err, ErrCorrupt) || !bytes.Equal(out.Bytes(), exp[:2000]) {
		t.Errorf("wrong check: expected 2000 bytes and %v, got: %d bytes, %v", ErrCorrupt, out.Len(), err)
	}
}

// limit is a writer that fails after n bytes, so that the fuzzer stops.
type limit struct{ n int }

func (l *limit) Write(p []byte) (int, error) {
	if l.n -= len(p); l.n < 0 {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

// FuzzDecode decodes hostile data with each decoder.
func FuzzDecode(f *testing.F) {
	b := read(f, "data.lzma")
	f.Add(byte(0), b[:5], b[13:])
	two, dict := lzma2(f)
	f.Add(byte(1), []byte{dict}, two)
	f.Add(byte(2), []byte{}, read(f, "data.xz"))
	f.Add(byte(2), []byte{}, read(f, "filters.xz"))
	f.Fuzz(func(_ *testing.T, kind byte, props, b []byte) {
		w := &limit{n: 1 << 20}
		switch kind % 3 {
		case 0:
			_, _ = Decode(w, b, props, 1<<40)
		case 1:
			if len(props) > 0 {
				_, _ = Decode2(w, b, props[0], 1<<40, kind&4 != 0)
			}
		default:
			_ = DecodeXZ(w, b)
		}
	})
}

func BenchmarkDecode2(b *testing.B) {
	src, dict := lzma2(b)
	b.SetBytes(int64(len(read(b, "data"))))
	for b.Loop() {
		if _, err := Decode2(io.Discard, src, dict, 1<<40, false); err != nil {
			b.Fatal(err)
		}
	}
}
