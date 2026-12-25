//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package archive

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/xo/magic/walk"
)

// arjFile returns a header of an ARJ archive, and the packed data of its
// file, which decodes to size bytes.
func arjFile(name string, flags, method, typ byte, packed string, size int) []byte {
	return append(arjHeader(11, 2, flags, method, typ, name, 0, uint32(len(packed)), uint32(size)), packed...)
}

// TestARJFiles holds the files that 7z writes. TestWalkARJ of the test module
// compares each case with 7z.
func TestARJFiles(t *testing.T) {
	t.Parallel()
	main := arjHeader(11, 2, 0, 0, 2, "x.arj", 0, 0, 0)
	end := []byte{0x60, 0xea, 0, 0}
	last := arjFile("last", 0, 0, 0, "last", 4)
	fastest, err := hex.DecodeString("20c000") // 4 times the byte A
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	bad := arjFile("b", 0, 0, 0, "b", 1)
	bad[10]++
	const lastLine = "last -rw-r--r-- last"
	for _, tt := range []struct {
		name  string
		files [][]byte
		exp   []string
	}{
		{"stored", [][]byte{arjFile("d/a", 0, 0, 0, "data", 9)}, []string{"d drwxr-xr-x ", "d/a -rw-r--r-- data", lastLine}},
		{"fastest", [][]byte{arjFile("a", 0, 4, 0, string(fastest), 4)}, []string{"a -rw-r--r-- AAAA", lastLine}},
		{"no such method", [][]byte{arjFile("a", 0, 5, 0, "data", 4)}, []string{"a -rw-r--r-- ", lastLine}},
		{"garbled", [][]byte{arjFile("a", 1, 0, 0, "data", 4)}, []string{"a -rw-r--r-- ", lastLine}},
		{"split", [][]byte{arjFile("a", 4, 0, 0, "data", 4), arjFile("b", 8, 0, 0, "data", 4)}, []string{lastLine}},
		{"twice", [][]byte{arjFile("a", 0, 0, 0, "1", 1), arjFile("a", 0, 0, 0, "2", 1)}, []string{"a -rw-r--r-- 2", lastLine}},
		{"folder, then file", [][]byte{arjFile("a", 0, 0, 3, "", 0), arjFile("a", 0, 0, 0, "1", 1)}, []string{"a -rw-r--r-- 1", lastLine}},
		{"file, then folder", [][]byte{arjFile("a", 0, 0, 0, "1", 1), arjFile("a/b", 0, 0, 0, "2", 1)}, []string{"a -rw-r--r-- 1", lastLine}},
		{"names", [][]byte{arjFile("../x", 0, 0, 0, "1", 1), arjFile("d/..", 0, 0, 0, "2", 1), arjFile("", 0, 0, 0, "3", 1)}, []string{"arj_0 -rw-r--r-- 3", "d drwxr-xr-x ", "d/_ -rw-r--r-- 2", lastLine, "x -rw-r--r-- 1"}},
	} {
		data := slices.Concat(main, slices.Concat(tt.files...), last, bad, last, end)
		var got []string
		// Each header is a match, and only the main header is extracted.
		for e, err := range walk.WalkBytes(context.Background(), data, walk.WithFormats("arj")) {
			if err != nil {
				t.Fatalf("%s: expected no error, got: %v", tt.name, err)
			}
			for m, err := range e.Members(context.Background()) {
				if err != nil {
					t.Fatalf("%s: expected no error, got: %v", tt.name, err)
				}
				line := m.Name + " " + m.Mode.String() + " "
				if m.Mode.IsRegular() {
					rc, err := m.Open()
					if err != nil {
						t.Fatalf("%s: expected no error, got: %v", tt.name, err)
					}
					b, _ := io.ReadAll(rc)
					line += string(b)
				}
				got = append(got, line)
			}
		}
		slices.Sort(got)
		slices.Sort(tt.exp)
		check(t, got, tt.exp...)
	}
}

// FuzzARJ extracts hostile archives. The CRC of each header is made right, so
// that the fuzzer reaches the files.
func FuzzARJ(f *testing.F) {
	f.Add([]byte("d/a\x00\x00data"), byte(0), byte(0), byte(0), uint32(4))
	f.Add([]byte("a\x00\x00\x20\xc0\x00"), byte(0), byte(4), byte(0), uint32(4))
	f.Add([]byte("../a\x00\x00\x00\x02\x00\x00\x10\x00\x7c"), byte(0), byte(1), byte(0), uint32(1<<31))
	f.Add([]byte("d\x00\x00"), byte(1), byte(1), byte(3), uint32(1))
	f.Fuzz(func(t *testing.T, b []byte, flags, method, typ byte, size uint32) {
		head := []byte{30, 11, 1, 2, flags, method, typ, 0, 0, 0, 0, 0}
		head = binary.LittleEndian.AppendUint32(head, uint32(len(b)))
		head = binary.LittleEndian.AppendUint32(head, size)
		head = append(append(head, make([]byte, 10)...), b[:min(len(b), 100)]...)
		file := binary.LittleEndian.AppendUint16([]byte{0x60, 0xea}, uint16(len(head)))
		file = binary.LittleEndian.AppendUint32(append(file, head...), crc32.ChecksumIEEE(head))
		file = append(file, 0, 0)
		data := slices.Concat(arjHeader(11, 2, 0, 0, 2, "x.arj", 0, 0, 0), file, b)
		for e, err := range walk.WalkBytes(context.Background(), data, walk.WithFormats("arj"), walk.WithMaxOutput(1<<20)) {
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			for m, err := range e.Members(context.Background()) {
				if err == nil && strings.Contains("/"+m.Name+"/", "/../") {
					t.Errorf("expected a path in the output, got: %q", m.Name)
				}
			}
		}
	})
}
