package zstd

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// limit is the most data that libmagic decodes.
const limit = 7 << 20

// TestDecode holds the answers of libzstd 1.6 for whole and damaged data.
// ZSTD_decompressStream stops at the end of the first frame.
func TestDecode(t *testing.T) {
	t.Parallel()
	src := read(t, "test", "corpus", "testdata", "utf8.txt.zst")
	exp := read(t, "testdata", "utf8.txt")
	sum := bytes.Clone(src)
	sum[len(sum)-1] ^= 1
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
		{"second frame", append(bytes.Clone(src), src...), limit, exp, ""},
		{"cut checksum", src[:len(src)-1], limit, exp, ""},
		{"cut block", src[:len(src)/2], limit, nil, ""},
		{"checksum", sum, limit, nil, "zstd error 22"},
	} {
		check(t, test.name, test.src, test.limit, test.exp, test.err)
	}
}

// TestFrames holds the answers of libzstd 1.6 for frames that no encoder
// writes. Each one is the frame without its magic. "raw" is a block of raw
// data, "rle" a block of one byte that repeats, and "packed" a block of
// compressed data.
func TestFrames(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, src string
		limit     int
		exp       string
		err       string
	}{
		// The header has a window of 1 KiB, and no size.
		{"raw", "0000 190000 616263", limit, "abc", ""},
		{"rle", "0000 1b0000 61", limit, "aaa", ""},
		{"cut raw", "0000 190000 6162", limit, "ab", ""},
		{"cut raw, limit", "0000 190000 6162", 1, "a", ""},
		{"two blocks", "0000 180000 616263 0b0000 64", limit, "abcd", ""},
		{"empty raw", "0000 010000", limit, "", ""},
		{"fault after the limit", "0000 180000 616263 070000", 2, "ab", ""},
		{"fault at the limit", "0000 180000 616263 070000", 3, "", "zstd error 20"},
		{"block type", "0000 070000", limit, "", "zstd error 20"},
		{"empty packed", "0000 050000", limit, "", "zstd error 20"},
		{"raw over the window", "0000 092000", limit, "", "zstd error 20"},
		{"rle over the window", "0000 0b2000 61", limit, "", "zstd error 20"},
		{"rle over the buffer", "0000 0bff00 61", limit, "", "zstd error 70"},
		{"no table", "0000 150000 0300", limit, "", "zstd error 30"},
		{"reserved bit", "0800 190000 616263", limit, "", "zstd error 14"},
		{"window over the bound", "00b0 190000 616263", limit, "", "zstd error 16"},
		{"window over the limit", "0090 190000 616263", limit, "", "zstd error 16"},
		{"dictionary", "010001 190000 616263", limit, "", "zstd error 32"},
		{"dictionary 0", "010000 190000 616263", limit, "abc", ""},
		// The header has a size of one byte, and the window is the size.
		{"size", "2003 190000 616263", limit, "abc", ""},
		{"size too large", "2004 190000 616263", limit, "", "zstd error 20"},
		{"size too small", "2002 190000 616263", limit, "", "zstd error 20"},
		{"size over the limit", "2003 190000 616263", 2, "ab", ""},
		{"size 0", "2000 010000", limit, "", ""},
		{"packed over the size", "2002 1d0000 616263", limit, "", "zstd error 72"},
		// The header has a size of 8 bytes and a window of 256 MiB. libzstd
		// takes the window when it holds the whole frame.
		{"large window, whole", "c090 0300000000000000 190000 616263", limit, "abc", ""},
		{"large window, cut", "c090 0300000000000000 190000 6162", limit, "", "zstd error 16"},
	} {
		src, err := hex.DecodeString("28b52ffd" + string(bytes.ReplaceAll([]byte(test.src), []byte(" "), nil)))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		check(t, test.name, src, test.limit, []byte(test.exp), test.err)
	}
	check(t, "magic", []byte("not zstd"), limit, nil, "zstd error 10")
	check(t, "cut magic", []byte{0x28, 0xb5}, limit, nil, "")
}

// FuzzDecode holds that no data gives more than the limit or a panic, and
// that data after a whole frame changes no answer.
func FuzzDecode(f *testing.F) {
	src := read(f, "test", "corpus", "testdata", "utf8.txt.zst")
	f.Add(src, uint16(65535))
	f.Add(append(bytes.Clone(src), src...), uint16(100))
	f.Fuzz(func(t *testing.T, src []byte, limit uint16) {
		out, err := decode(src, int(limit))
		if len(out) > int(limit) || err != nil && out != nil {
			t.Fatalf("expected at most %d bytes or an error, got: %d, %v", limit, len(out), err)
		}
		n, ferr := frameSize(src)
		if ferr != nil {
			return
		}
		again, aerr := decode(src[:n], int(limit))
		if (aerr == nil) != (err == nil) || !bytes.Equal(out, again) {
			t.Fatalf("expected the answer of the first %d bytes, got: %v and %v", n, err, aerr)
		}
	})
}

func check(t *testing.T, name string, src []byte, limit int, exp []byte, text string) {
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
