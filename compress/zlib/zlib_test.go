package zlib

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// limit is the most data that libmagic decodes.
const limit = 7 << 20

// faults holds deflate data with each fault that zlib names. The texts are
// those of zlib 1.4.
var faults = []struct{ src, exp string }{
	{"7f", "invalid block type"},
	{"39d8644199", "invalid stored block lengths"},
	{"f56b23", "too many length or distance symbols"},
	{"bc227e5d", "invalid code lengths set"},
	{"ec011200", "invalid bit length repeat"},
	{"dc2d320d096b3f5943", "invalid code -- missing end-of-block"},
	{"1c5c0691316746628477936fc2", "invalid literal/lengths set"},
	{"1b2b", "invalid literal/length code"},
	{"43f9", "invalid distance code"},
	{"83e1", "invalid distance too far back"},
}

// TestFaults holds that each fault has the text of zlib, in both formats.
func TestFaults(t *testing.T) {
	t.Parallel()
	for _, test := range faults {
		src, err := hex.DecodeString(test.src)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if out, err := gzipped(member(src), limit); err == nil || err.Error() != test.exp || out != nil {
			t.Errorf("gzip %s: expected %q, got: %q, %v", test.src, test.exp, out, err)
		}
		if out, err := zlibData(append([]byte{0x78, 0x9c}, src...), limit); err == nil || err.Error() != test.exp || out != nil {
			t.Errorf("zlib %s: expected %q, got: %q, %v", test.src, test.exp, out, err)
		}
	}
}

// TestHeader holds the faults that zlib finds outside of the deflate data.
func TestHeader(t *testing.T) {
	t.Parallel()
	whole := packed(t, []byte("hello, world\n"))
	sum := bytes.Clone(whole)
	sum[len(sum)-1] ^= 1
	for _, test := range []struct {
		name string
		src  []byte
		exp  string
	}{
		{"checksum", sum, "incorrect data check"},
		{"dictionary", []byte{0x78, 0xbb, 1, 2, 3, 4, 3, 0}, "need dictionary"},
	} {
		if out, err := zlibData(test.src, limit); err == nil || err.Error() != test.exp || out != nil {
			t.Errorf("%s: expected %q, got: %q, %v", test.name, test.exp, out, err)
		}
	}
}

// TestCut holds that data that is cut short gives no error, and all of the
// data that comes before the cut.
func TestCut(t *testing.T) {
	t.Parallel()
	exp := text(t)
	const header = 2
	src := packed(t, exp)
	last := 0
	for n := header; n <= len(src); n++ {
		a, err := zlibData(src[:n], limit)
		if err != nil {
			t.Fatalf("zlib, %d bytes: expected no error, got: %v", n, err)
		}
		if !bytes.HasPrefix(exp, a) || len(a) < last {
			t.Fatalf("zlib, %d bytes: expected the start of the text, got: %d bytes", n, len(a))
		}
		last = len(a)
		if n == header {
			continue
		}
		b, err := gzipped(member(src[header:n]), limit)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("gzip, %d bytes: expected %d bytes, got: %d bytes, %v", n, len(a), len(b), err)
		}
	}
	if last != len(exp) {
		t.Errorf("expected %d bytes, got: %d", len(exp), last)
	}
}

// TestLastSymbol holds that a symbol whose last bit is the last bit of the
// data counts. compress/flate waits for the byte after it.
func TestLastSymbol(t *testing.T) {
	t.Parallel()
	// A fixed block with the letter a, without the end of the block.
	out, err := gzipped(member([]byte{0x4b, 0x04}), limit)
	if err != nil || string(out) != "a" {
		t.Errorf("expected %q, got: %q, %v", "a", out, err)
	}
}

// TestLimit holds that a decoder gives no more than its limit, and reports
// no fault that is after it.
func TestLimit(t *testing.T) {
	t.Parallel()
	exp := text(t)
	src := packed(t, exp)
	src[len(src)-1] ^= 1
	for _, n := range []int{1, 100, len(exp) - 1} {
		out, err := zlibData(src, n)
		if err != nil || !bytes.Equal(out, exp[:n]) {
			t.Errorf("expected %d bytes, got: %d, %v", n, len(out), err)
		}
	}
}

// FuzzCheck holds that check agrees with compress/flate: a fault is a fault
// for both, and data without one gives the same number of bytes.
func FuzzCheck(f *testing.F) {
	for _, test := range faults {
		src, err := hex.DecodeString(test.src)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(src, uint16(100))
	}
	f.Add(packed(f, text(f))[2:], uint16(65535))
	f.Fuzz(func(t *testing.T, src []byte, limit uint16) {
		n, fault := check(src, int(limit))
		if n > int(limit) {
			t.Fatalf("expected at most %d bytes, got: %d", limit, n)
		}
		out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(src)), int64(limit)))
		cut := errors.Is(err, io.ErrUnexpectedEOF)
		switch {
		case fault != "" && err == nil && len(out) < int(limit):
			t.Fatalf("expected no fault, got: %q", fault)
		case fault == "" && err != nil && !cut:
			// zlib finds a set of codes that is empty only when it needs a
			// code, so it can wait for more data.
			more := append(bytes.Clone(src), make([]byte, 512)...)
			if _, fault := check(more, 1<<20); fault == "" {
				t.Fatalf("expected the fault %v, got none", err)
			}
		case fault == "" && (n < len(out) || err == nil && n != len(out)):
			t.Fatalf("expected %d bytes, got: %d", len(out), n)
		}
		got, err := gzipped(member(src), int(limit))
		switch {
		case len(src) == 0:
		case fault != "" && (err == nil || err.Error() != fault):
			t.Fatalf("expected %q, got: %v", fault, err)
		case fault == "" && (err != nil || len(got) != n):
			t.Fatalf("expected %d bytes, got: %d, %v", n, len(got), err)
		}
	})
}

// member returns a member of gzip with src as its data, and no trailer.
func member(src []byte) []byte {
	return append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, src...)
}

func packed(tb testing.TB, b []byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	if err := w.Close(); err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	return buf.Bytes()
}

func text(tb testing.TB) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "utf8.txt"))
	if err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	return b
}
