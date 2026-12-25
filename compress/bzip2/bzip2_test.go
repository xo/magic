package bzip2

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// limit is the most data that libmagic decodes.
const limit = 7 << 20

// TestDecode holds the answers of libbz2 1.0.8 for whole and damaged data.
// BZ2_bzDecompress stops at the end of the first stream.
func TestDecode(t *testing.T) {
	t.Parallel()
	src := read(t, "test", "corpus", "testdata", "utf8.txt.bz2")
	exp := read(t, "testdata", "utf8.txt")
	change := func(i int, c byte) []byte {
		b := bytes.Clone(src)
		b[i] = c
		return b
	}
	for _, test := range []struct {
		name  string
		src   []byte
		limit int
		exp   []byte
		err   string
	}{
		{"whole", src, limit, exp, ""},
		{"limit", src, 100, exp[:100], ""},
		{"trailing data", append(bytes.Clone(src), "trailing"...), limit, exp, ""},
		{"second stream", append(bytes.Clone(src), src...), limit, exp, ""},
		{"cut", src[:len(src)-1], limit, exp, ""},
		{"cut block", src[:len(src)/2], limit, nil, ""},
		{"level", change(3, 'x'), limit, nil, "bunzip error -5"},
		{"magic of the block", change(4, 0), limit, nil, "bunzip error -4"},
		{"checksum of the block", change(10, src[10]^1), limit, nil, "bunzip error -4"},
		{"checksum of the stream", change(len(src)-2, src[len(src)-2]^1), limit, nil, "bunzip error -4"},
	} {
		got, err := decode(test.src, test.limit)
		text := ""
		if err != nil {
			text = err.Error()
		}
		if text != test.err || !bytes.Equal(got, test.exp) {
			t.Errorf("%s: expected %d bytes, %q, got: %d bytes, %q", test.name, len(test.exp), test.err, len(got), text)
		}
	}
}

// FuzzDecode holds that no data gives more than the limit or a panic, and
// that data after the first stream changes no answer.
func FuzzDecode(f *testing.F) {
	src := read(f, "test", "corpus", "testdata", "utf8.txt.bz2")
	f.Add(src, uint16(65535))
	f.Add(append(bytes.Clone(src), src...), uint16(100))
	f.Fuzz(func(t *testing.T, src []byte, limit uint16) {
		out, err := decode(src, int(limit))
		if len(out) > int(limit) || err != nil && out != nil {
			t.Fatalf("expected at most %d bytes or an error, got: %d, %v", limit, len(out), err)
		}
		r := &firstStream{src: src}
		n := 0
		for {
			if _, err := r.ReadByte(); err != nil {
				break
			}
			n++
		}
		if n == len(src) {
			return
		}
		again, aerr := decode(src[:n], int(limit))
		if (aerr == nil) != (err == nil) || !bytes.Equal(out, again) {
			t.Fatalf("expected the answer of the first %d bytes, got: %v and %v", n, err, aerr)
		}
	})
}

// TestFirstStream holds that the end of a stream is found at each bit of a
// byte, with the four bytes that hold the rest of the magic and the checksum.
func TestFirstStream(t *testing.T) {
	t.Parallel()
	const magic, sum = 0x177245385090, 0x01020304
	for shift := range 8 {
		b := binary.BigEndian.AppendUint64(nil, uint64(magic)<<(16-shift)|uint64(sum)>>(16+shift))
		b = binary.BigEndian.AppendUint32(b, uint32(uint64(sum)<<(16-shift)))
		exp := 10
		if shift > 0 {
			exp++
		}
		r := &firstStream{src: append(b, "after the stream"...)}
		n := 0
		for {
			if _, err := r.ReadByte(); err != nil {
				break
			}
			n++
		}
		if n != exp {
			t.Errorf("shift %d: expected %d bytes, got: %d", shift, exp, n)
		}
	}
}

func read(tb testing.TB, path ...string) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, path...)...))
	if err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	return b
}
