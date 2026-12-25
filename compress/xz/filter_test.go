package xz

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// samples returns the files of testdata, and the data that each one holds.
// code.bin holds instructions that each filter changes, with random
// addresses, and 3 bytes after them that no filter finishes. xz 5.8.5
// compressed it with each filter alone, with three of them (chain.xz), and
// in blocks of 300 bytes (blocks.xz).
func samples(tb testing.TB) (map[string][]byte, []byte) {
	tb.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "*.xz"))
	if err != nil || len(paths) == 0 {
		tb.Fatalf("expected the files of testdata, got: %d, %v", len(paths), err)
	}
	m := map[string][]byte{}
	for _, p := range paths {
		m[strings.TrimSuffix(filepath.Base(p), ".xz")] = load(tb, p)
	}
	return m, load(tb, filepath.Join("testdata", "code.bin"))
}

func load(tb testing.TB, path string) []byte {
	tb.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	return b
}

// TestFilters holds that each filter gives the data that xz compressed, and
// that the data is not the same without the filter.
func TestFilters(t *testing.T) {
	t.Parallel()
	files, exp := samples(t)
	for name, src := range files {
		check(t, name, decodeXZ, src, limit, exp, "")
		end := headerSize + int(src[headerSize])*4
		h, err := readBlockHeader(src[headerSize:end])
		if err != nil || len(h.filters) == 0 {
			t.Errorf("%s: expected a filter, got: %d, %v", name, len(h.filters), err)
			continue
		}
		raw, _, err := lzma2(src[end+4:], h.dict, limit)
		if err != nil || bytes.HasPrefix(exp, raw) {
			t.Errorf("%s: expected data that the filter changes, got: the same, %v", name, err)
		}
	}
}

// TestFiltersLimit holds that a limit gives the start of the data at each
// byte. A filter then needs the bytes after the limit.
func TestFiltersLimit(t *testing.T) {
	t.Parallel()
	files, exp := samples(t)
	for name, src := range files {
		for n := 1; n <= len(exp); n++ {
			if out, err := decodeXZ(src, n); err != nil || !bytes.Equal(out, exp[:n]) {
				t.Errorf("%s: expected %d bytes, got: %d, %v", name, n, len(out), err)
				break
			}
		}
	}
}

// TestFiltersCut holds that data that is cut short gives no error, and only
// bytes that the filter finished.
func TestFiltersCut(t *testing.T) {
	t.Parallel()
	files, exp := samples(t)
	for name, src := range files {
		last := 0
		for n := range len(src) + 1 {
			out, err := decodeXZ(src[:n], limit)
			if err != nil || !bytes.HasPrefix(exp, out) || len(out) < last {
				t.Errorf("%s, %d bytes: expected the start of the data, got: %d bytes, %v", name, n, len(out), err)
				break
			}
			last = len(out)
		}
	}
}

// TestFilterHeader holds the errors of liblzma 5.8 for the filters in the
// header of a block. The data of the block is "abc" in a chunk of LZMA2 that
// is not compressed.
func TestFilterHeader(t *testing.T) {
	t.Parallel()
	const lzma2 = "21 01 00"
	for _, test := range []struct {
		name    string
		filters string // the ID, the size of the properties and the properties
		exp     string
		err     string
	}{
		{"none", lzma2, "abc", ""},
		{"delta", "03 01 00" + lzma2, "a\xc3\x26", ""},
		{"x86", "04 00" + lzma2, "abc", ""},
		{"x86, start 1", "04 04 01000000" + lzma2, "abc", ""},
		{"start 0", "06 04 00000000" + lzma2, "abc", ""},
		{"three filters", "03 01 ff 0b 04 02000000 0a 04 04000000" + lzma2, "abc", ""},
		{"the same filter", "04 00 04 00 04 00" + lzma2, "abc", ""},
		{"delta, no properties", "03 00" + lzma2, "", "unxz error 8"},
		{"delta, two properties", "03 02 0000" + lzma2, "", "unxz error 8"},
		{"x86, short properties", "04 03 000000" + lzma2, "", "unxz error 8"},
		{"x86, long properties", "04 05 0000000000" + lzma2, "", "unxz error 8"},
		{"powerpc, start 2", "05 04 02000000" + lzma2, "", "unxz error 8"},
		{"ia64, start 8", "06 04 08000000" + lzma2, "", "unxz error 8"},
		{"arm, start 2", "07 04 02000000" + lzma2, "", "unxz error 8"},
		{"armthumb, start 1", "08 04 01000000" + lzma2, "", "unxz error 8"},
		{"armthumb, start 2", "08 04 02000000" + lzma2, "abc", ""},
		{"sparc, start 2", "09 04 02000000" + lzma2, "", "unxz error 8"},
		{"arm64, start 2", "0a 04 02000000" + lzma2, "", "unxz error 8"},
		{"riscv, start 1", "0b 04 01000000" + lzma2, "", "unxz error 8"},
		{"ID 0", "00 00" + lzma2, "", "unxz error 8"},
		{"ID 2", "02 00" + lzma2, "", "unxz error 8"},
		{"ID 12", "0c 00" + lzma2, "", "unxz error 8"},
		{"reserved ID", "808080808080808040 00" + lzma2, "", "unxz error 9"},
		{"no LZMA2", "04 00", "", "unxz error 8"},
		{"LZMA2 twice", lzma2 + lzma2, "", "unxz error 8"},
		{"LZMA2 first", lzma2 + "04 00", "", "unxz error 8"},
		{"LZMA2 first, damaged", lzma2 + "04 7f", "", "unxz error 9"},
		{"start 2, damaged", "05 04 02000000 21 7f", "", "unxz error 9"},
	} {
		check(t, test.name, decodeXZ, stream(t, test.filters), limit, []byte(test.exp), test.err)
	}
}

// stream returns an xz stream without an index and without a check, whose
// block has the filters that the hexadecimal text gives.
func stream(t *testing.T, filters string) []byte {
	t.Helper()
	f, err := hex.DecodeString(strings.ReplaceAll(filters, " ", ""))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	count := 0
	for b := f; len(b) > 0; count++ {
		for b[0]&0x80 != 0 {
			b = b[1:]
		}
		b = b[min(2+int(b[1]), len(b)):]
	}
	h := append([]byte{0, byte(count - 1)}, f...)
	for len(h)%4 != 0 {
		h = append(h, 0)
	}
	h[0] = byte(len(h) / 4)
	sum := func(b []byte) []byte {
		return binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	}
	out := append([]byte("\xfd7zXZ\x00"), sum([]byte{0, 0})...)
	return slices.Concat(out, sum(h), []byte{chunkCopyNew, 0, 2}, []byte("abc"), []byte{chunkEnd, 0})
}

// pieces is a coder that gives its data in pieces, and its end with the last
// byte.
type pieces struct {
	b    []byte
	size int
}

func (p *pieces) code(out []byte) (int, bool, error) {
	n := copy(out[:min(len(out), p.size)], p.b)
	p.b = p.b[n:]
	return n, len(p.b) == 0, nil
}

// FuzzFilter holds that a filter gives the same data in one call and in many
// small ones, and as many bytes as it gets.
func FuzzFilter(f *testing.F) {
	_, code := samples(f)
	for id := uint8(filterDelta); id <= filterRISCV; id++ {
		f.Add(code, id, uint32(4096), uint8(5), uint8(7))
	}
	f.Fuzz(func(t *testing.T, b []byte, id uint8, start uint32, in, room uint8) {
		flt := filter{id: filterDelta + uint64(id)%9, start: start &^ 15, dist: 1 + int(start%256)}
		exp := make([]byte, len(b))
		n, end, err := flt.coderOf(&pieces{b, len(b)}).code(exp)
		if n != len(b) || !end || err != nil {
			t.Fatalf("expected %d bytes and the end, got: %d, %v, %v", len(b), n, end, err)
		}
		c := flt.coderOf(&pieces{b, 1 + int(in)})
		var got []byte
		buf := make([]byte, 1+int(room))
		for end = false; !end; {
			if len(got) > len(b) {
				t.Fatalf("expected %d bytes, got: more", len(b))
			}
			if n, end, err = c.code(buf); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			got = append(got, buf[:n]...)
		}
		if !bytes.Equal(got, exp) {
			t.Fatalf("expected the same data in pieces of %d and %d bytes", 1+int(in), 1+int(room))
		}
	})
}
