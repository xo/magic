package xz

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"

	"github.com/ulikunitz/xz"
)

// limit is the most data that libmagic decodes.
const limit = 7 << 20

// TestDecodeXZ holds the answers of liblzma 5.8 for whole and damaged data.
// lzma_code stops at the end of the first stream.
func TestDecodeXZ(t *testing.T) {
	t.Parallel()
	src := read(t, "test", "corpus", "testdata", "utf8.txt.xz")
	exp := read(t, "testdata", "utf8.txt")
	const footer = 12
	blockEnd := headerSize + int(src[headerSize])*4
	// change returns src with c at i, and the checksum of the bytes from
	// start to end after it.
	change := func(i int, c byte, start, end int) []byte {
		b := bytes.Clone(src)
		b[i] = c
		if end > 0 {
			binary.LittleEndian.PutUint32(b[end:], crc32.ChecksumIEEE(b[start:end]))
		}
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
		{"cut footer", src[:len(src)-1], limit, exp, ""},
		{"cut header", src[:headerSize-1], limit, nil, ""},
		{"magic", change(0, 0, 0, 0), limit, nil, "unxz error 7"},
		{"flags of the stream", change(7, 0x11, 6, 8), limit, nil, "unxz error 8"},
		{"checksum of the header", change(8, src[8]^1, 0, 0), limit, nil, "unxz error 9"},
		{"flags of the block", change(headerSize+1, 0x04, headerSize, blockEnd), limit, nil, "unxz error 8"},
		{"data", change(30, src[30]^1, 0, 0), limit, nil, "unxz error 9"},
		{"checksum of the footer", change(len(src)-footer, src[len(src)-footer]^1, 0, 0), limit, nil, "unxz error 9"},
	} {
		check(t, test.name, decodeXZ, test.src, test.limit, test.exp, test.err)
	}
}

// TestCutXZ holds that a stream that is cut short gives the data of each
// block and of each chunk before the cut.
func TestCutXZ(t *testing.T) {
	t.Parallel()
	const size = 700
	exp := read(t, "testdata", "utf8.txt")
	var buf bytes.Buffer
	w, err := xz.WriterConfig{BlockSize: size}.NewWriter(&buf)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err := w.Write(exp); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	src := buf.Bytes()
	d := &decoder{src: src, limit: limit}
	if err := d.stream(); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if n := (len(exp) + size - 1) / size; len(d.sizes) != n || n < 2 {
		t.Fatalf("expected %d blocks, got: %d", n, len(d.sizes))
	}
	first := headerSize + int(d.sizes[0].unpadded+3)&^3
	last := 0
	for n := range len(src) + 1 {
		out, err := decodeXZ(src[:n], limit)
		if err != nil {
			t.Fatalf("%d bytes: expected no error, got: %v", n, err)
		}
		if !bytes.HasPrefix(exp, out) || len(out) < last {
			t.Fatalf("%d bytes: expected the start of the text, got: %d bytes", n, len(out))
		}
		if n >= first && len(out) < size {
			t.Fatalf("%d bytes: expected the first block, got: %d bytes", n, len(out))
		}
		last = len(out)
	}
	if last != len(exp) {
		t.Errorf("expected %d bytes, got: %d", len(exp), last)
	}
	if out, err := decodeXZ(src[:first+(len(src)-first)/3], limit); err != nil || len(out) <= size {
		t.Errorf("expected data of the second block, got: %d bytes, %v", len(out), err)
	}
}

// TestDecodeLZMA holds the answers of liblzma 5.8 for lzma data.
func TestDecodeLZMA(t *testing.T) {
	t.Parallel()
	src := read(t, "test", "corpus", "testdata", "utf8.txt.lzma")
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
		{"cut header", src[:12], limit, nil, ""},
		{"properties", change(0, 225), limit, nil, "unxz error 7"},
		{"dictionary", change(1, 1), limit, nil, "unxz error 7"},
		{"size", change(12, 1), limit, nil, "unxz error 7"},
		{"first byte", change(13, 1), limit, nil, "unxz error 9"},
	} {
		check(t, test.name, decodeLZMA, test.src, test.limit, test.exp, test.err)
	}
}

// FuzzDecode holds that no data gives more than the limit, or a panic.
func FuzzDecode(f *testing.F) {
	for _, name := range []string{"utf8.txt.xz", "utf8.txt.lzma"} {
		f.Add(read(f, "test", "corpus", "testdata", name), uint16(65535))
	}
	files, _ := samples(f)
	for _, src := range files {
		f.Add(src, uint16(700))
	}
	f.Fuzz(func(t *testing.T, src []byte, limit uint16) {
		for _, decode := range []func([]byte, int) ([]byte, error){decodeXZ, decodeLZMA} {
			out, err := decode(src, int(limit))
			if len(out) > int(limit) || err != nil && out != nil {
				t.Fatalf("expected at most %d bytes or an error, got: %d, %v", limit, len(out), err)
			}
		}
	})
}

func check(t *testing.T, name string, decode func([]byte, int) ([]byte, error), src []byte, limit int, exp []byte, text string) {
	t.Helper()
	got, err := decode(src, limit)
	s := ""
	if err != nil {
		s = err.Error()
	}
	if s != text || !bytes.Equal(got, exp) {
		t.Errorf("%s: expected %d bytes, %q, got: %d bytes, %q", name, len(exp), text, len(got), s)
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
