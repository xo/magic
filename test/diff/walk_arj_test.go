package diff

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// arjFile is a header of an ARJ archive that TestWalkARJ writes, and the
// packed data of its file.
type arjFile struct {
	name    string
	flags   byte
	method  byte
	typ     byte
	first   int // the size of the first header, or 0 for 30
	size    uint32
	packed  []byte
	claim   uint32 // the size of the packed data, or 0 for its true size
	comment string
	mode    uint16
	ext     []byte // the extended headers, with no end
	badCRC  bool
}

// bytes writes the header and the data.
func (f *arjFile) bytes() []byte {
	first := f.first
	if first == 0 {
		first = 30
	}
	b := []byte{byte(first), 11, 1, 2, f.flags, f.method, f.typ, 0, 0, 0x60, 0x21, 0x5a}
	claim := f.claim
	if claim == 0 {
		claim = uint32(len(f.packed))
	}
	b = binary.LittleEndian.AppendUint32(b, claim)
	b = binary.LittleEndian.AppendUint32(b, f.size)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = append(b, 0, 0)
	b = binary.LittleEndian.AppendUint16(b, f.mode)
	b = append(b, 0, 0)
	b = append(b, make([]byte, max(first-len(b), 0))...)
	b = append(b, f.name...)
	b = append(b, 0)
	b = append(b, f.comment...)
	b = append(b, 0)
	h := []byte{0x60, 0xea}
	h = binary.LittleEndian.AppendUint16(h, uint16(len(b)))
	crc := crc32.ChecksumIEEE(b)
	if f.badCRC {
		crc++
	}
	h = binary.LittleEndian.AppendUint32(append(h, b...), crc)
	return slices.Concat(h, f.ext, []byte{0, 0}, f.packed)
}

// arjEnd is the header that ends an archive.
var arjEnd = []byte{0x60, 0xea, 0, 0}

// arjArchive writes an archive with the files fs.
func arjArchive(fs ...arjFile) []byte {
	b := (&arjFile{name: "x.arj", typ: 2}).bytes()
	for _, f := range fs {
		b = append(b, f.bytes()...)
	}
	return append(b, arjEnd...)
}

// randomARJ writes an archive with files of random headers. It damages the
// packed data of some, and cuts some archives.
func randomARJ(rng *rand.Rand, packed map[byte][]byte) []byte {
	names := []string{
		"a", "b.txt", "d", "d/a", "d/b/c", "../x", "/abs", "a//b", "", ".", "d/", "sp ", "a\\b", "\xe9", "é", "d/..", "x\x01y", "A",
		strings.Repeat("n", 255), strings.Repeat("n", 256),
	}
	fs := make([]arjFile, 0, 8)
	for range rng.IntN(6) {
		f := arjFile{name: names[rng.IntN(len(names))], mode: uint16(rng.Uint32()), size: 12000}
		switch rng.IntN(8) {
		case 0, 1, 2:
			f.packed = []byte("stored data")
		case 3:
			f.typ, f.size = 3, 0
		default:
			f.method = byte(1 + rng.IntN(4))
			f.packed = slices.Clone(packed[f.method])
			switch rng.IntN(4) {
			case 0:
				f.packed = f.packed[:rng.IntN(len(f.packed))]
			case 1:
				for range 1 + rng.IntN(3) {
					f.packed[rng.IntN(len(f.packed))] ^= 1 << rng.IntN(8)
				}
			}
		}
		switch rng.IntN(16) {
		case 0:
			f.flags = 1 << rng.IntN(8)
		case 1:
			f.typ = byte(rng.IntN(8))
		case 2:
			f.method = byte(rng.IntN(12))
		case 3:
			f.first = 28 + rng.IntN(40)
		case 4:
			f.size = uint32(rng.IntN(20000))
		case 5:
			f.comment = "a comment"
		case 6:
			f.ext = []byte{3, 0, 'a', 'b', 'c', 1, 2, 3, 4}
		case 7:
			f.badCRC = rng.IntN(2) == 0
		}
		fs = append(fs, f)
	}
	b := arjArchive(fs...)
	if rng.IntN(5) == 0 {
		b = b[:len(b)-rng.IntN(len(b)/2)]
	}
	return b
}

// TestWalkARJ writes ARJ archives with each method, type, flag and name that
// changes what 7z does, and compares the files of the walker with what
// binwalk-ng writes, which runs 7z. It skips without 7z. When arj is
// installed, it compares archives that arj wrote too.
func TestWalkARJ(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	const random = 300
	bw := oracle.OpenBinwalk(t)
	packed := map[byte][]byte{}
	for m := byte(1); m <= 4; m++ {
		b, err := os.ReadFile(filepath.Join("..", "..", "compress", "arj", "testdata", fmt.Sprintf("text.m%d", max(m&4, 1))))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		packed[m] = b
	}
	a := arjFile{name: "a", packed: []byte("first")}
	z := arjFile{name: "z.txt", packed: []byte("last")}
	text := func(m byte) arjFile { return arjFile{name: "text", method: m, size: 12000, packed: packed[m]} }
	named := func(name string) arjFile { return arjFile{name: name, packed: []byte("data")} }
	folder := func(name string) arjFile { return arjFile{name: name, typ: 3} }
	files := map[string][]byte{
		"methods":       arjArchive(text(1), arjFile{name: "t2", method: 2, size: 12000, packed: packed[2]}, arjFile{name: "t4", method: 4, size: 12000, packed: packed[4]}, z),
		"no file":       arjArchive(),
		"main only":     arjArchive()[:len(arjArchive())-4],
		"empty file":    arjArchive(arjFile{name: "e"}),
		"empty files":   arjArchive(arjFile{name: "e", method: 1}, arjFile{name: "f", method: 4}),
		"no name":       arjArchive(named(""), z),
		"long comment":  arjArchive(arjFile{name: "a", comment: strings.Repeat("c", 2567), packed: []byte("1")}, z),
		"long header":   arjArchive(a, arjFile{name: "b", comment: strings.Repeat("c", 2568), packed: []byte("1")}, z),
		"claim":         arjArchive(arjFile{name: "a", packed: []byte("first"), claim: 1 << 31}, z),
		"twice":         arjArchive(a, z, named("a")),
		"folder, file":  arjArchive(folder("a"), a, z),
		"full folder":   arjArchive(named("a/b"), a, z),
		"file, folder":  arjArchive(a, folder("a"), named("a/b"), z),
		"long folder":   arjArchive(named("q/"+strings.Repeat("d", 256)+"/x"), z),
		"long path":     arjArchive(named(strings.Repeat("d/", 1200)+"x"), z),
		"split, folder": arjArchive(folder("a"), arjFile{name: "a", flags: 4, packed: []byte("x")}, z),
	}
	for m := range 12 {
		files[fmt.Sprintf("method %d", m)] = arjArchive(arjFile{name: "a", method: byte(m), size: 5, packed: []byte("\x20\xc0\x00\xff\xff")}, z)
	}
	for f := range 8 {
		files[fmt.Sprintf("flag %d", f)] = arjArchive(a, arjFile{name: "a", flags: 1 << f, packed: []byte("second")}, z)
		files[fmt.Sprintf("type %d", f)] = arjArchive(arjFile{name: "a", typ: byte(f), packed: []byte("data")}, z)
	}
	rng := rand.New(rand.NewPCG(0x61726a, 0x77616c6b))
	for i := range random {
		files[fmt.Sprintf("random %d", i)] = randomARJ(rng, packed)
	}
	arjPrograms(t, files)

	dir := t.TempDir()
	differ, written := 0, 0
	for i, name := range sortedNames(files) {
		b := files[name]
		if i%4 == 1 {
			b = slices.Concat([]byte("some bytes before"), b, []byte("and after"))
		}
		written += extracted(b, "arj")
		if msg := extractCompare(bw, dir, i, corpus.Input{Name: name, Data: b}, []string{"arj"}); msg != "" {
			if differ++; differ <= 20 {
				t.Error(msg)
			}
		}
	}
	t.Logf("%d archives, %d extracted, %d differ", len(files), written, differ)
}

// arjPrograms adds the archives that the program arj writes, when it is
// installed: each method, a comment, volumes, a password and chapters.
func arjPrograms(t *testing.T, files map[string][]byte) {
	t.Helper()
	program, err := exec.LookPath("arj")
	if err != nil {
		t.Log("no arj: the archives of arj are not compared")
		return
	}
	src, dst := t.TempDir(), t.TempDir()
	var text strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&text, "line %d of the text, %d\n", i, i*i*7)
	}
	noise := make([]byte, 40000)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	for name, b := range map[string][]byte{"text.txt": []byte(text.String()), "d/noise": noise, "d/e/one": []byte("1"), "empty": nil} {
		p := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	comment := filepath.Join(dst, "comment")
	if err := os.WriteFile(comment, []byte("a comment\n"), 0o644); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for name, args := range map[string][]string{
		"m0": {"-m0"}, "m1": {"-m1"}, "m2": {"-m2"}, "m3": {"-m3"}, "m4": {"-m4"},
		"comment": {"-z" + comment}, "volumes": {"-v30k"}, "garbled": {"-gsecret"},
	} {
		args = append([]string{"a", "-r", "-y", "-i"}, args...)
		cmd := exec.Command(program, append(args, filepath.Join(dst, name+".arj"), ".")...)
		cmd.Dir = src
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: expected no error, got: %v, %s", name, err, out)
		}
	}
	made, err := os.ReadDir(dst)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, e := range made {
		if e.Name() == "comment" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dst, e.Name()))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		files["arj "+e.Name()] = b
	}
}
