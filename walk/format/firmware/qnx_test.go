//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package firmware_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/format/firmware"
)

// qnxSamples are the samples of QNX IFS that hold one image each.
var qnxSamples = []string{"5", "6", "7", "8", "9", "10"}

func readQNXSample(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "corpus", "testdata", "walk", "qnx_ifs-"+name+".bin"))
	if err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	return b
}

// TestQNXIFS extracts an image that is bare, and images that are stored or
// compressed with zlib, LZO, gzip and UCL. TestWalkQNX of the test module checks
// the files against binwalk-ng.
func TestQNXIFS(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("The quick brown fox jumps over the lazy dog.\n", 9)
	exp := []string{
		`bin drwxr-xr-x ""`,
		`etc drwxr-xr-x ""`,
		`dev drwxr-xr-x ""`,
		fmt.Sprintf("bin/tool -rwxr-xr-x %q", text),
		`bin/link Lrwxrwxrwx "../bin/tool"`,
		`etc/conf -rw-r--r-- "name = qnx\n"`,
		`dev/null -rw-rw-rw- "c 3 2"`,
		`dev/hd0 -rw------- "b 2 1"`,
		`dev/pipe -rw------- "fifo"`,
		`dev/sem -rw------- "n 5 3"`,
		`dev/sock -rw------- "socket"`,
	}
	slices.Sort(exp)
	for _, name := range qnxSamples {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for e, err := range walk.WalkBytes(context.Background(), readQNXSample(t, name), walk.WithFormats("qnx_ifs")) {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				for m, err := range e.Members(context.Background()) {
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					content := m.Link
					if m.Mode.IsRegular() {
						r, err := m.Open()
						if err != nil {
							t.Fatalf("expected no error, got: %v", err)
						}
						b, err := io.ReadAll(r)
						if err != nil {
							t.Fatalf("expected no error, got: %v", err)
						}
						content = string(b)
					}
					got = append(got, fmt.Sprintf("%s %v %q", m.Name, m.Mode, content))
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, exp) {
				t.Errorf("expected %q, got: %q", exp, got)
			}
		})
	}
}

// TestQNXIFSFalseHeaders extracts an image that holds only false headers,
// which share their directory entries. The entries have no end, so each header
// is not valid. Without a limit on the entries, the walker reads 5,000
// headers with 100,000 entries each.
func TestQNXIFSFalseHeaders(t *testing.T) {
	t.Parallel()
	const headers, entries = 5000, 100000
	le := binary.LittleEndian
	head := bytes.Repeat([]byte{0}, 96*headers)
	size := len(head) + 24*entries
	for i := range headers {
		h := head[96*i:]
		copy(h, "imagefs")
		le.PutUint32(h[8:], uint32(size-96*i))
		le.PutUint32(h[12:], uint32(size-96*i-4))
		le.PutUint32(h[16:], uint32(len(head)-96*i))
	}
	entry := make([]byte, 24)
	entry[0] = 24
	fs := slices.Concat(head, bytes.Repeat(entry, entries))
	data := make([]byte, 64, 64+len(fs))
	copy(data, "\xEB\x7E\xFF\x00\x01\x00")
	le.PutUint16(data[8:], 64)
	le.PutUint32(data[32:], 64)
	le.PutUint32(data[36:], uint32(64+len(fs)))
	r := firmware.QNXIFS.Extract(append(data, fs...), 0, nil)
	if r.OK {
		t.Errorf("expected no image, got: %+v", r)
	}
}

// FuzzQNXIFS extracts hostile images. The fuzzer changes the file system
// before the test packs it as an image that is stored, so that it does not
// need to find a valid checksum, and also gives the bytes as an image.
func FuzzQNXIFS(f *testing.F) {
	for _, name := range qnxSamples {
		f.Add(readQNXSample(f, name))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		stored := make([]byte, 64, 64+len(data))
		copy(stored, "\xEB\x7E\xFF\x00\x01\x00")
		binary.LittleEndian.PutUint16(stored[8:], 64)
		binary.LittleEndian.PutUint32(stored[32:], 64)
		binary.LittleEndian.PutUint32(stored[36:], uint32(64+len(data)))
		for _, b := range [][]byte{data, append(stored, data...)} {
			r := firmware.QNXIFS.Extract(b, 0, nil)
			if r.OK && (r.Size <= 0 || r.Size > len(b)) {
				t.Errorf("expected a size of 1 to %d, got: %d", len(b), r.Size)
			}
			for e, err := range walk.WalkBytes(context.Background(), b, walk.WithFormats("qnx_ifs"), walk.WithMaxOutput(16<<20)) {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				for _, err := range e.Members(context.Background()) {
					_ = err // a hostile image does not have to extract
				}
			}
		}
	})
}
