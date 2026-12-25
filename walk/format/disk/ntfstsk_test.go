//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package disk

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/xo/magic/walk"
)

// The image of ntfsImage has clusters of 512 bytes. The table of files has 40
// records of 1024 bytes at cluster 8, and the data of files is after it.
const (
	ntfsTestClusters = 160
	ntfsTestMFT      = 8
	ntfsTestData     = ntfsTestMFT + 80
)

// ntfsRecord is a record of the table of files.
type ntfsRecord struct {
	flags uint16 // 1 for a file, 3 for a folder
	base  uint64
	attrs [][]byte
}

// ntfsUTF16 is a name in UTF-16.
func ntfsUTF16(name string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(name)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// ntfsRef is the reference of a record. The root folder has the sequence
// number 5, and the other records have 1.
func ntfsRef(n uint64) uint64 {
	if n == ntfsRootAddr {
		return n | 5<<48
	}
	return n | 1<<48
}

// ntfsTestHead writes the fields that all attributes have, and the name.
func ntfsTestHead(typ uint32, name string, size int) []byte {
	le := binary.LittleEndian
	n := ntfsUTF16(name)
	b := make([]byte, size, size+len(n))
	le.PutUint32(b, typ)
	b[9] = byte(len(n) / 2)
	le.PutUint16(b[10:], uint16(size))
	return append(b, n...)
}

// ntfsTestPad ends an attribute: it aligns b, and writes its size.
func ntfsTestPad(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
	return b
}

// ntfsResident is a resident attribute.
func ntfsResident(typ uint32, name string, data []byte) []byte {
	le := binary.LittleEndian
	b := ntfsTestHead(typ, name, 24)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	le.PutUint32(b[16:], uint32(len(data)))
	le.PutUint16(b[20:], uint16(len(b)))
	return ntfsTestPad(append(b, data...))
}

// ntfsTestRuns are the runs of an attribute that is not resident.
type ntfsTestRuns struct {
	name string
	vcn  uint64
	size int
	init int
	unit uint16   // the logarithm of the clusters of a compressed unit
	runs [][2]int // the clusters and the first one, or -1 for a hole
}

// attr is the attribute.
func (r ntfsTestRuns) attr(typ uint32) []byte {
	le := binary.LittleEndian
	b := ntfsTestHead(typ, r.name, 64)
	b[8] = 1
	if r.unit > 0 {
		b[12] = 1
	}
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	le.PutUint16(b[32:], uint16(len(b)))
	le.PutUint16(b[34:], r.unit)
	clusters, last := 0, 0
	for _, run := range r.runs {
		clusters += run[0]
		if run[1] < 0 {
			b = append(b, 0x01, byte(run[0]))
			continue
		}
		b = append(b, 0x21, byte(run[0]))
		b = le.AppendUint16(b, uint16(run[1]-last))
		last = run[1]
	}
	b = append(b, 0)
	le.PutUint64(b[16:], r.vcn)
	le.PutUint64(b[24:], r.vcn+uint64(clusters)-1)
	if r.vcn == 0 {
		le.PutUint64(b[40:], uint64(max(clusters*512, r.size)))
		le.PutUint64(b[48:], uint64(r.size))
		le.PutUint64(b[56:], uint64(r.init))
	}
	return ntfsTestPad(b)
}

// ntfsTestName is the content of $FILE_NAME.
func ntfsTestName(parent uint64, name string, dir bool) []byte {
	le := binary.LittleEndian
	n := ntfsUTF16(name)
	b := make([]byte, 66, 66+len(n))
	le.PutUint64(b, ntfsRef(parent))
	if dir {
		le.PutUint32(b[56:], 0x10000000)
	}
	b[64], b[65] = byte(len(n)/2), 1
	return append(b, n...)
}

// ntfsTestEntry is an entry of the index of a folder.
func ntfsTestEntry(n, parent uint64, name string, dir bool) []byte {
	le := binary.LittleEndian
	key := ntfsTestName(parent, name, dir)
	b := le.AppendUint64(nil, ntfsRef(n))
	b = append(b, make([]byte, 8)...)
	b = append(b, key...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	le.PutUint16(b[8:], uint16(len(b)))
	le.PutUint16(b[10:], uint16(len(key)))
	return b
}

// ntfsTestIndex is the header of an index and its entries.
func ntfsTestIndex(from int, flags byte, entries ...[]byte) []byte {
	le := binary.LittleEndian
	last := make([]byte, 16)
	last[8], last[12] = 16, 2
	b := slices.Concat(make([]byte, from), bytes.Join(entries, nil), last)
	le.PutUint32(b, uint32(from))
	le.PutUint32(b[4:], uint32(len(b)))
	le.PutUint32(b[8:], uint32(len(b)))
	b[12] = flags
	return b
}

// ntfsTestRoot is $INDEX_ROOT.
func ntfsTestRoot(flags byte, entries ...[]byte) []byte {
	le := binary.LittleEndian
	index := ntfsTestIndex(16, flags, entries...)
	b := make([]byte, 16, 16+len(index))
	le.PutUint32(b, ntfsAttrName)
	le.PutUint32(b[4:], 1)
	le.PutUint32(b[8:], 1024)
	b[12] = 2
	return ntfsResident(ntfsAttrRoot, "$I30", append(b, index...))
}

// ntfsTestListed is an entry of $ATTRIBUTE_LIST.
func ntfsTestListed(typ uint32, vcn, n uint64) []byte {
	le := binary.LittleEndian
	b := make([]byte, 32)
	le.PutUint32(b, typ)
	b[4], b[7] = 32, 26
	le.PutUint64(b[8:], vcn)
	le.PutUint64(b[16:], ntfsRef(n))
	return b
}

// ntfsTestSectors writes the marks of a record of 2 sectors.
func ntfsTestSectors(b []byte, off int) {
	binary.LittleEndian.PutUint16(b[4:], uint16(off))
	b[6] = 3
	b[off] = 7
	for i := 1; i <= 2; i++ {
		copy(b[off+2*i:], b[i*512-2:i*512])
		copy(b[i*512-2:], b[off:off+2])
	}
}

// The content of files of ntfsImage.
var (
	ntfsTestText = []byte("a small file\n")
	ntfsTestLong = bytes.Repeat([]byte("0123456789abcde\n"), 110) // 1760 bytes
)

// ntfsTestUnit is a compressed unit of 16 clusters: 2 chunks of 4096 bytes,
// and the second one is not compressed.
func ntfsTestUnit() ([]byte, []byte) {
	raw := bytes.Repeat(ntfsTestLong, 3)[:4096]
	// "ab", and a match of 4094 bytes at the distance 2.
	b := []byte{0x04, 0xB0, 0x04, 'a', 'b', 0xFB, 0x1F}
	b = binary.LittleEndian.AppendUint16(b, 0x3FFF)
	return append(b, raw...), append(bytes.Repeat([]byte("ab"), 2048), raw...)
}

// ntfsImage returns an NTFS image, and the files that tsk_recover writes for
// it. The value of a folder is nil.
func ntfsImage() ([]byte, map[string][]byte) {
	le := binary.LittleEndian
	img := make([]byte, ntfsTestClusters*512)
	at := ntfsTestData
	// put writes data to the next clusters, and returns the first one.
	put := func(data []byte) int {
		n := at
		copy(img[n*512:], data)
		at += (len(data) + 511) / 512
		return n
	}
	copy(img, "\xEB\x52\x90NTFS    ")
	le.PutUint16(img[11:], 512)
	img[13] = 1
	img[21] = 0xF8
	le.PutUint64(img[40:], ntfsTestClusters-1)
	le.PutUint64(img[48:], ntfsTestMFT)
	le.PutUint64(img[56:], 1)
	img[64], img[68] = 0xF6, 0xF6
	img[510], img[511] = 0x55, 0xAA

	unit, plain := ntfsTestUnit()
	long := put(ntfsTestLong)
	packed := put(unit)
	first := put(ntfsTestLong[:512])
	second := put(ntfsTestLong[512:])
	file := func(parent uint64, name string, attrs ...[]byte) ntfsRecord {
		return ntfsRecord{flags: 1, attrs: append([][]byte{ntfsResident(ntfsAttrName, "", ntfsTestName(parent, name, false))}, attrs...)}
	}
	data := func(b []byte) []byte { return ntfsResident(ntfsAttrData, "", b) }
	list := slices.Concat(ntfsTestListed(ntfsAttrName, 0, 30), ntfsTestListed(ntfsAttrData, 0, 30), ntfsTestListed(ntfsAttrData, 1, 31))
	recs := map[uint64]ntfsRecord{
		0:  file(5, "$MFT", ntfsTestRuns{size: 40 << 10, init: 40 << 10, runs: [][2]int{{80, ntfsTestMFT}}}.attr(ntfsAttrData)),
		3:  file(5, "$Volume", ntfsResident(ntfsAttrVersion, "", []byte{0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0})),
		6:  file(5, "$Bitmap", ntfsTestRuns{size: 20, init: 20, runs: [][2]int{{1, 1}}}.attr(ntfsAttrData)),
		10: file(5, "$UpCase", data([]byte("a system file"))),
		24: file(5, "$small", data(ntfsTestText)),
		25: file(5, "long", ntfsTestRuns{size: len(ntfsTestLong), init: 1000, runs: [][2]int{{4, long}}}.attr(ntfsAttrData)),
		26: file(5, "packed", ntfsTestRuns{size: 9000, init: 9000, unit: 4, runs: [][2]int{{9, packed}, {7, -1}, {16, -1}}}.attr(ntfsAttrData)),
		27: file(5, "holes", ntfsTestRuns{size: 2000, init: 2000, runs: [][2]int{{1, long}, {2, -1}, {1, long + 1}}}.attr(ntfsAttrData)),
		// A stream with a name is not written, and an empty file is not.
		28: file(32, "stream", data([]byte("main")), ntfsResident(ntfsAttrData, "other", []byte("other"))),
		29: file(5, "empty", data(nil)),
		// The data of 30 is in two records.
		30: {flags: 1, attrs: [][]byte{ntfsResident(ntfsAttrList, "", list), ntfsResident(ntfsAttrName, "", ntfsTestName(32, "two records", false)), ntfsTestRuns{size: len(ntfsTestLong), init: len(ntfsTestLong), runs: [][2]int{{1, first}}}.attr(ntfsAttrData)}},
		31: {flags: 1, base: ntfsRef(30), attrs: [][]byte{ntfsTestRuns{vcn: 1, runs: [][2]int{{3, second}}}.attr(ntfsAttrData)}},
		// No folder has the name of 33, a deleted file has 34, and the
		// index has an old number for 35.
		33: file(32, "no\x7Findex", data(ntfsTestText)),
		34: file(32, "deleted", data(ntfsTestText)),
		35: file(32, "old", data(ntfsTestText)),
	}
	deleted := recs[34]
	deleted.flags = 0
	recs[34] = deleted
	old := ntfsTestEntry(35, 32, "old", false)
	old[6] = 9
	block := make([]byte, 1024)
	copy(block, "INDX")
	copy(block[24:], ntfsTestIndex(40, 0, ntfsTestEntry(28, 32, "stream", false), ntfsTestEntry(30, 32, "two records", false), ntfsTestEntry(34, 32, "deleted", false), old))
	ntfsTestSectors(block, 40)
	recs[32] = ntfsRecord{flags: 3, attrs: [][]byte{
		ntfsResident(ntfsAttrName, "", ntfsTestName(5, "folder", true)),
		ntfsTestRoot(1),
		ntfsTestRuns{name: "$I30", size: 1024, init: 1024, runs: [][2]int{{2, put(block)}}}.attr(ntfsAttrAlloc),
	}}
	recs[5] = ntfsRecord{flags: 3, attrs: [][]byte{
		ntfsResident(ntfsAttrName, "", ntfsTestName(5, ".", true)),
		ntfsTestRoot(0, ntfsTestEntry(24, 5, "$small", false), ntfsTestEntry(10, 5, "$UpCase", false), ntfsTestEntry(32, 5, "folder", true)),
	}}
	for n, r := range recs {
		b := img[ntfsTestMFT*512+int(n)*1024:][:1024]
		copy(b, "FILE")
		le.PutUint16(b[16:], uint16(ntfsRef(n)>>48))
		le.PutUint16(b[40:], uint16(len(r.attrs)+1))
		b[20] = 56
		le.PutUint16(b[22:], r.flags)
		le.PutUint64(b[32:], r.base)
		for i, a := range r.attrs {
			le.PutUint16(a[14:], uint16(i+1))
		}
		body := append(bytes.Join(r.attrs, nil), 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0)
		if 56+len(body) > len(b) {
			panic("a record of the test is too long")
		}
		copy(b[56:], body)
		le.PutUint32(b[24:], uint32(56+len(body)))
		le.PutUint32(b[28:], 1024)
		ntfsTestSectors(b, 48)
	}
	cut := slices.Concat(ntfsTestLong[:1000], make([]byte, len(ntfsTestLong)-1000))
	holes := slices.Concat(ntfsTestLong[:512], make([]byte, 1024), ntfsTestLong[512:976])
	return img, map[string][]byte{
		"rootfs":                    nil,
		"rootfs/$small":             ntfsTestText,
		"rootfs/long":               cut,
		"rootfs/packed":             slices.Concat(plain, make([]byte, 9000-len(plain))),
		"rootfs/holes":              holes,
		"rootfs/folder":             nil,
		"rootfs/folder/stream":      []byte("main"),
		"rootfs/folder/two records": ntfsTestLong,
		"rootfs/folder/no^index":    ntfsTestText,
	}
}

// walkNTFS returns the files that the walker writes for img.
func walkNTFS(tb testing.TB, img []byte) map[string][]byte {
	tb.Helper()
	got := map[string][]byte{}
	for e, err := range walk.WalkBytes(tb.Context(), img) {
		if err != nil {
			tb.Fatalf("expected no error, got: %v", err)
		}
		if e.Format != "ntfs" || e.Offset != 0 {
			continue
		}
		for m, err := range e.Members(tb.Context()) {
			if errors.Is(err, walk.ErrNotExtracted) {
				break
			}
			if err != nil {
				tb.Fatalf("expected no error, got: %v", err)
			}
			if m.Mode.IsDir() {
				got[m.Name] = nil
				continue
			}
			r, err := m.Open()
			if err != nil {
				tb.Fatalf("expected no error, got: %v", err)
			}
			b, err := io.ReadAll(r)
			if err != nil {
				tb.Fatalf("expected no error, got: %v", err)
			}
			got[m.Name] = b
		}
	}
	return got
}

// compareFiles reports the files that differ.
func compareFiles(t *testing.T, exp, got map[string][]byte) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(exp)) {
		b, ok := got[name]
		switch {
		case !ok:
			t.Errorf("expected the file %q, got: none", name)
		case !bytes.Equal(b, exp[name]):
			t.Errorf("expected %d bytes in %q, got: %d other bytes", len(exp[name]), name, len(b))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(got)) {
		if _, ok := exp[name]; !ok {
			t.Errorf("expected no file %q, got: %d bytes", name, len(got[name]))
		}
	}
}

func TestNTFS(t *testing.T) {
	t.Parallel()
	img, exp := ntfsImage()
	compareFiles(t, exp, walkNTFS(t, img))
}

// TestNTFSProgram runs tsk_recover on the image of the test, and on copies
// with damage.
func TestNTFSProgram(t *testing.T) {
	t.Parallel()
	program, err := exec.LookPath("tsk_recover")
	if err != nil {
		t.Skip("tsk_recover is not on PATH")
	}
	img, exp := ntfsImage()
	compareFiles(t, exp, recoverNTFS(t, program, img))
	for _, d := range ntfsDamage {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			b := bytes.Clone(img)
			d.damage(b)
			compareFiles(t, recoverNTFS(t, program, b), walkNTFS(t, b))
		})
	}
}

// ntfsDamage are copies of the image with damage, and whether tsk_recover
// writes any file.
var ntfsDamage = []struct {
	name   string
	damage func(b []byte)
	files  bool
}{
	{"mark of the boot sector", func(b []byte) { b[510] = 0 }, false},
	{"version", func(b []byte) {
		copy(ntfsTestAt(b, 3, 0), bytes.Replace(bytes.Clone(ntfsTestAt(b, 3, 0)), []byte{3, 1}, []byte{4, 1}, 1))
	}, false},
	{"table of files", func(b []byte) { ntfsTestAt(b, 0, 510)[0]++ }, false},
	{"root folder", func(b []byte) { ntfsTestAt(b, 5, 1022)[0]++ }, false},
	{"offset of the attributes", func(b []byte) { ntfsTestAt(b, 25, 21)[0] = 9 }, false},
	{"offset in a record of a list", func(b []byte) { ntfsTestAt(b, 31, 21)[0] = 9 }, true},
	{"magic of a file", func(b []byte) { ntfsTestAt(b, 25, 0)[0] = 0 }, true},
	{"sequence of a file", func(b []byte) { ntfsTestAt(b, 24, 16)[0]++ }, true},
	{"base of a record", func(b []byte) { ntfsTestAt(b, 31, 32)[0]++ }, true},
	{"two lists of attributes", func(b []byte) { ntfsTestAt(b, 30, 176)[0] = ntfsAttrList }, false},
	{"size over the clusters", func(b []byte) { ntfsTestSize(b, 26, 6)[0] = 1 }, true},
	{"size below 0", func(b []byte) { ntfsTestSize(b, 27, 7)[0] = 0x80 }, true},
	{"size of the initialized data", func(b []byte) { ntfsTestSize(b, 27, 15)[0] = 0x80 }, true},
	{"index", func(b []byte) { copy(ntfsTestFind(b, "INDX"), "INDY") }, true},
	{"mark of an index", func(b []byte) { ntfsTestFind(b, "INDX")[40]++ }, true},
	{"compressed data", func(b []byte) { ntfsTestFind(b, "\x04ab\xFB\x1F")[0]-- }, true},
	{"match", func(b []byte) { ntfsTestFind(b, "\x04ab\xFB\x1F")[4] = 0xFF }, true},
}

// ntfsTestFind is the image from the first place of data.
func ntfsTestFind(b []byte, data string) []byte {
	i := bytes.Index(b, []byte(data))
	if i < 0 {
		panic("the image of the test has no " + data)
	}
	return b[i:]
}

// ntfsTestSize is the size of the data of the record n, from a byte.
func ntfsTestSize(b []byte, n, off int) []byte {
	return ntfsTestFind(ntfsTestAt(b, n, 56), "\x80\x00\x00\x00")[48+off:]
}

// ntfsTestAt is the record n from a byte.
func ntfsTestAt(b []byte, n, off int) []byte {
	return b[ntfsTestMFT*512+n*1024:][off:1024]
}

func TestNTFSDamage(t *testing.T) {
	t.Parallel()
	img, _ := ntfsImage()
	for _, test := range ntfsDamage {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			b := bytes.Clone(img)
			test.damage(b)
			if got := len(walkNTFS(t, b)) > 0; got != test.files {
				t.Errorf("expected files %t, got: %t", test.files, got)
			}
		})
	}
}

// recoverNTFS returns the files that tsk_recover writes for img.
func recoverNTFS(t *testing.T, program string, img []byte) map[string][]byte {
	t.Helper()
	dir := t.TempDir()
	name := filepath.Join(dir, "image")
	if err := os.WriteFile(name, img, 0o600); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	got := map[string][]byte{}
	if err := exec.CommandContext(ctx, program, "-i", "raw", "-a", name, filepath.Join(dir, "out", "rootfs")).Run(); err != nil {
		return got
	}
	root := os.DirFS(filepath.Join(dir, "out"))
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil || name == ".":
			return nil //nolint:nilerr // tsk_recover makes no folder when it writes no file
		case d.IsDir():
			got[name] = nil
			return nil
		}
		got[name], err = fs.ReadFile(root, name)
		return err //nolint:wrapcheck // the test reports it
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return got
}

// TestNTFSLimits gives images that ask for much work.
func TestNTFSLimits(t *testing.T) {
	t.Parallel()
	le := binary.LittleEndian
	tests := []struct {
		name   string
		damage func(b []byte)
	}{
		// "packed" is record 26, and its data comes after its name.
		{"unit of 32 GiB", func(b []byte) { b[13] = 1; le.PutUint16(ntfsTestAttr(b, 26)[34:], 16) }},
		{"size", func(b []byte) {
			a := ntfsTestAttr(b, 26)
			le.PutUint64(a[40:], 1<<62)
			le.PutUint64(a[48:], 1<<62)
		}},
		{"start", func(b []byte) { le.PutUint64(ntfsTestAttr(b, 25)[16:], 1<<63) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			b, _ := ntfsImage()
			test.damage(b)
			for name, data := range walkNTFS(t, b) {
				if len(data) > 1<<20 {
					t.Errorf("expected a small file %q, got: %d bytes", name, len(data))
				}
			}
		})
	}
}

// ntfsTestAttr is the record n from its data attribute.
func ntfsTestAttr(b []byte, n int) []byte {
	r := ntfsTestAt(b, n, 56)
	for binary.LittleEndian.Uint32(r) != ntfsAttrData {
		r = r[binary.LittleEndian.Uint32(r[4:]):]
	}
	return r
}

func TestNTFSText(t *testing.T) {
	t.Parallel()
	tests := []struct {
		units []uint16
		exp   string
	}{
		{[]uint16{'a', 0, 'b'}, "a"},
		{[]uint16{0xD83D, 0xDE00}, "\U0001F600"},
		{[]uint16{0xD83D, 'a', 'b'}, "^b"},
		{[]uint16{0xDE00, 'a'}, "^a"},
		{[]uint16{'a', 0xD83D}, "a^"},
		{[]uint16{0x7F, 0x1F, 0x80, 0xFFFF}, "^\x1F\u0080\uFFFF"},
	}
	for _, test := range tests {
		var b []byte
		for _, u := range test.units {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		if got := ntfsText(b); got != test.exp {
			t.Errorf("%x: expected %q, got: %q", test.units, test.exp, got)
		}
	}
}

// FuzzNTFS damages 8 bytes of the image. The first bytes of the input give
// the places.
func FuzzNTFS(f *testing.F) {
	img, _ := ntfsImage()
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{0x15, 0x10, 0xFF, 0x35, 0x10, 0x01})
	f.Add([]byte(strings.Repeat("\x40\x74\x02", 8)))
	f.Fuzz(func(_ *testing.T, data []byte) {
		b := bytes.Clone(img)
		for ; len(data) >= 3; data = data[3:] {
			b[(int(data[0])|int(data[1])<<8|int(data[2])>>7<<16)%len(b)] ^= data[2]
		}
		fs, ok := openNTFS(b)
		if !ok {
			return
		}
		total := 0
		names, _ := fs.dir(fs.root())
		for _, n := range names {
			if m := fs.meta(n.addr); m != nil && m.size > 0 {
				m.read(func(p []byte) bool {
					total += len(p)
					return total < 1<<20
				})
			}
			fs.dir(n.addr)
		}
	})
}
