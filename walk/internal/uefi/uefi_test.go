//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package uefi

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

var le = binary.LittleEndian

// guid returns the bytes of the text of a GUID.
func guid(s string) []byte {
	var a uint32
	var b, c uint16
	var d []byte
	if _, err := fmt.Sscanf(strings.Replace(s[:23], "-", " ", 3)+s[24:], "%08x %04x %04x %x", &a, &b, &c, &d); err != nil {
		panic(err)
	}
	return append(le.AppendUint16(le.AppendUint16(le.AppendUint32(nil, a), b), c), d...)
}

const (
	guidFFS2  = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
	guidOther = "367ae684-335d-4671-a16d-899dbfea6b88"
)

func pad(b []byte, n int) []byte {
	for len(b)%n != 0 {
		b = append(b, 0xFF)
	}
	return b
}

// makeVolume makes a volume with one block.
func makeVolume(guidText string, files ...[]byte) []byte {
	body := bytes.Join(files, nil)
	const header = volumeHeader + 16
	b := append(make([]byte, 16), guid(guidText)...)
	b = le.AppendUint64(b, uint64(header+len(body)))
	b = append(b, "_FVH\xFF\xFF\x00\x00"...)
	b = le.AppendUint16(b, header)
	b = append(b, 0, 0, 0, 0, 0, 2)
	b = le.AppendUint32(b, uint32(len(body)))
	b = append(b, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	return append(b, body...)
}

// makeFile makes a file, whose GUID is n repeated.
func makeFile(n, typ byte, parts ...[]byte) []byte {
	return makeFileGUID(bytes.Repeat([]byte{n}, 16), typ, parts...)
}

func makeFileGUID(g []byte, typ byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	b := append(slices.Clone(g), 0, 0, typ, 0)
	b = le.AppendUint32(b, uint32(fileHeader+len(body))|0xF8<<24)
	return pad(append(b, body...), 8)
}

func makeSection(typ byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	b := le.AppendUint32(nil, uint32(4+len(body))|uint32(typ)<<24)
	return pad(append(b, body...), 4)
}

func makeGUIDSection(guidText string, preamble, data []byte) []byte {
	b := le.AppendUint16(guid(guidText), uint16(24+len(preamble)))
	return makeSection(2, append(b, 1, 0), preamble, data)
}

// makeCapsule makes a UEFI capsule.
func makeCapsule(body []byte) []byte {
	b := le.AppendUint32(slices.Clone(capsuleUEFI), 32)
	b = le.AppendUint32(le.AppendUint32(b, 0), uint32(32+len(body)))
	return append(append(b, 0, 0, 0, 0), body...)
}

// Sections of the type 0x10 with a text, as the program compresses them.
var (
	packedEFI   = []byte("\x12\x00\x00\x00\x16\x00\x00\x00\x00\x08\x33\x6D\x66\x1B\xEE\x29\x30\x68\x91\x95\xC0\x26\x0A\x5D\xC0\x00")
	packedTiano = []byte("\x16\x00\x00\x00\x22\x00\x00\x00\x00\x0A\x38\x4D\x69\x45\xF9\x91\xCE\x0E\xC4\xA2\x20\xB6\x49\x40\x1A\x0C\xD8\xEF\x78\x00")
)

func gzipped(data []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write(data)
	_ = w.Close()
	return b.Bytes()
}

func amdZlib(data []byte) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(data)
	_ = w.Close()
	b := le.AppendUint32(make([]byte, 0x14), uint32(z.Len()))
	return append(append(b, make([]byte, 0x100-0x18)...), z.Bytes()...)
}

// listing returns the names of the files, their sizes and their sums, in the
// order of the names.
func listing(files []File) string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, fmt.Sprintf("%s %d %08x\n", f.Name, len(f.Data), crc32.ChecksumIEEE(f.Data)))
	}
	slices.Sort(out)
	return strings.Join(out, "")
}

type image struct {
	name string
	data []byte
}

// images returns an image for each part of the parser.
func images() []image {
	leaf := func(s string) []byte { return makeSection(0x10, []byte(s)) }
	small := makeVolume(guidFFS2, makeFile(0x22, 7, leaf("driver")))
	one := func(typ byte, parts ...[]byte) []byte {
		return makeVolume(guidFFS2, makeFile(0x11, typ, parts...))
	}
	compressed := func(typ byte, data []byte) []byte {
		return makeSection(1, []byte{100, 0, 0, 0, typ}, data)
	}
	nvar := []byte("NVAR\x10\x00\xFF\xFF\xFF\x82\x00Setup")
	empty := slices.Clone(small)
	clear(empty[32:40])
	return []image{
		{"nothing", []byte("no firmware is here, only a text")},
		{"one byte", []byte{1}},
		{"sections", one(7, leaf("driver"), makeSection(0x15, []byte("a\x00\x00\x00")), makeSection(0x77, []byte("?")))},
		{"padding", one(0xF0, []byte("text"))},
		{"volume in a section", one(0xB, makeSection(0x17, small), makeSection(0x17, []byte("HEAD"), small))},
		{"EFI", one(7, compressed(1, packedEFI), compressed(2, packedEFI))},
		{"Tiano", one(7, compressed(1, packedTiano), makeGUIDSection(guidTiano, nil, packedTiano), makeGUIDSection(guidTiano, []byte("head"), packedTiano))},
		{"stored", one(7, compressed(0, leaf("stored")))},
		{"zlib", one(7, makeGUIDSection(guidZlib, nil, amdZlib(leaf("zlib"))), makeGUIDSection(guidZlib, nil, []byte("no zlib")))},
		{"gzip", one(7, makeGUIDSection(guidGzip, nil, slices.Concat(gzipped(leaf("gzip")), gzipped(leaf("more")))), makeGUIDSection(guidGzip, nil, []byte("no gzip")))},
		{"gzip with a cut section", one(7, makeGUIDSection(guidGzip, nil, gzipped([]byte("ab"))))},
		{"raw file", one(1, small)},
		{"raw file with more", one(1, []byte("before"), small, []byte("after"))},
		{"raw file with a bad volume", one(1, []byte("before_FVH"), bytes.Repeat([]byte("."), 99), small)},
		{"unknown file", one(0, small, small)},
		{"variables", makeVolume(guidFFS2, makeFileGUID(guid(guidNVAR), 2, nvar, nvar, []byte("\xFF\xFF\xFF\xFF\xFF")))},
		{"no variables", makeVolume(guidFFS2, makeFileGUID(guid(guidNVAR), 2, []byte("text")))},
		{"volume with no files", makeVolume("fff12b8d-7696-4c8b-a985-2747075b4f50", nvar)},
		{"other GUID", one(2, makeGUIDSection(guidOther, []byte("preamble"), small), makeGUIDSection(guidVolume, nil, small))},
		{"static GUID", one(2, makeGUIDSection(guidStatic, bytes.Repeat([]byte("p"), 180), leaf("static")), makeGUIDSection(guidStatic, nil, small))},
		{"bad compressed sections", one(7, compressed(3, []byte("first")), compressed(3, small), compressed(1, []byte("last")), makeSection(0x18, make([]byte, 20)))},
		{"raw sections", one(7, makeSection(0x19, small), makeSection(0x19, []byte("text")), makeSection(0x19, []byte("123456789A.."), small))},
		{"raw section with more", one(7, makeSection(0x19, small, small))},
		{"large section", one(7, append([]byte("\xFF\xFF\xFF\x10\x0B\x00\x00\x00"), "abc"...))},
		{"bytes after the sections", one(7, makeSection(0x01, []byte("\x05\x00\x00\x00\x00"), leaf("a"), make([]byte, 2)))},
		{"cut compressed section", one(7, makeSection(1, []byte{1}))},
		{"volume of 0 bytes", one(1, empty)},
		{"UEFI capsule", makeCapsule(small)},
		{"UEFI capsule and more", append(makeCapsule(small), "more bytes"...)},
		{"EFI capsule", slices.Concat(capsuleEFI, []byte{80}, make([]byte, 63), small)},
		{"capsule with no volume", makeCapsule([]byte("text"))},
		{"volumes", slices.Concat(small, small, []byte("tail"), small, []byte("the end"))},
		{"after FF", slices.Concat(bytes.Repeat([]byte{0xFF}, 2048), small)},
		{"flash", makeFlash(makeME(), small)},
		{"ME", makeME()},
		{"PFS", makePFS(small)},
		{"PFH", makePFH(small, []byte("text"), makePFS(small))},
		{"PFH with ME", makePFH(makeME())},
	}
}

// makeFlash makes a flash image with an ME and a BIOS region.
func makeFlash(me, volume []byte) []byte {
	b := append(bytes.Repeat([]byte{0xFF}, 16), "\x5A\xA5\xF0\x0F\x03\x00\x04\x04\x06\x03"...)
	b = append(b, make([]byte, 0x40-len(b))...)
	for _, n := range []uint16{0, 0, 2, 2, 1, 1, 0x7FFF, 0, 0, 0} {
		b = le.AppendUint16(b, n)
	}
	b = append(pad(b, 0x1000), pad(me, 0x1000)...)
	return pad(slices.Concat(b, make([]byte, 64), []byte("_FVH no volume.."), volume, volume), 0x1000)
}

// makeME makes a container of the Intel ME: a partition with a manifest, a
// partition with a directory, and one with no data.
func makeME() []byte {
	parts := [][]byte{makeManifest(), makeDirectory(), []byte("text")}
	b := append(make([]byte, 16), "$FPT\x04\x00\x00\x00"...)
	b = append(b, make([]byte, 24)...)
	at := 0x30 + 4*0x20
	for i, p := range parts {
		b = append(b, "PRT"...)
		b = append(b, byte('0'+i), 0, 0, 0, 0)
		b = le.AppendUint32(le.AppendUint32(b, uint32(at)), uint32(len(p)))
		b = append(b, make([]byte, 16)...)
		at += len(p)
	}
	b = append(b, "none\x00\x00\x00\x00\xFF\xFF\xFF\xFF"...)
	b = append(b, make([]byte, 20)...)
	return append(b, bytes.Join(parts, nil)...)
}

// makeManifest makes a manifest with a stored module, a module with Huffman
// codes and its table, and two tagged records.
func makeManifest() []byte {
	const header = 0x290
	b := le.AppendUint32(slices.Clone(meManifestMagic[:4]), (header-12)/4)
	b = append(b, make([]byte, 0x18-len(b))...)
	b = le.AppendUint32(b, 2*meModule2/4+4)
	b = append(b, "$MN2\x02\x00\x00\x00"...)
	b = append(b, make([]byte, 0x284-len(b))...)
	b = append(b, "FTPR\x00\x00\x00\x00\x00\x00\x00\x00"...)
	data := uint32(header + 2*meModule2 + 16)
	for i, size := range []uint32{6, 80} {
		b = append(b, "$MME"...)
		b = append(b, fmt.Sprintf("MODULE%d", i)...)
		b = append(b, make([]byte, 0x38-0x0B)...)
		b = le.AppendUint32(le.AppendUint32(le.AppendUint32(b, data), 0), size)
		b = append(b, make([]byte, 12)...)
		b = le.AppendUint32(b, uint32(i)<<4)
		b = append(b, make([]byte, 12)...)
		data += size
	}
	b = append(b, "$SKU\x02\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF"...)
	b = append(b, "stored"...)
	table := append([]byte("LLUT"), 2, 0, 0, 0)
	table = le.AppendUint32(append(table, make([]byte, 8)...), 5)
	// The place of the data counts from the start of the container.
	table = le.AppendUint32(table, 0x30+4*0x20+data-8)
	return append(b, append(table, append(make([]byte, 40), "TABLE...codes..."...)...)...)
}

// makeDirectory makes a directory with one module and its metadata. The
// program passes over the first entry.
func makeDirectory() []byte {
	b := []byte("$CPD\x03\x00\x00\x00\x00\x00\x00\x00NAME")
	at := uint32(len(b) + 3*0x18)
	for _, e := range []string{"first", "a.met", "gone"} {
		b = append(b, (e + strings.Repeat("\x00", 12-len(e)))...)
		b = le.AppendUint32(b, at)
		size := uint32(8)
		if e == "gone" {
			size = 1 << 20
		}
		b = le.AppendUint32(le.AppendUint32(b, size), 0)
	}
	return append(b, "metadata"...)
}

// makePFS makes an update of Dell with a section of volumes, a section of
// another type and a section in two parts.
func makePFS(volume []byte) []byte {
	wrap := func(b []byte) []byte {
		h := le.AppendUint32([]byte("PFS.HDR.\x01\x00\x00\x00"), uint32(len(b)))
		h = le.AppendUint32(append(h, b...), uint32(len(b)))
		return append(h, "\x00\x00\x00\x00PFS.FTR."...)
	}
	section := func(g string, data []byte, tails ...string) []byte {
		b := append(guid(g), "\x01\x00\x00\x00AN\x00\x00"...)
		b = append(b, make([]byte, 16)...)
		b = le.AppendUint32(b, uint32(len(data)))
		for _, s := range tails {
			b = le.AppendUint32(b, uint32(len(s)))
		}
		b = append(append(b, make([]byte, 16)...), data...)
		return append(b, strings.Join(tails, "")...)
	}
	part := func(data []byte) []byte {
		return section(guidOther, append(make([]byte, 0x248), data...), "sig", "", "")
	}
	return wrap(slices.Concat(
		section(guidPFSVolumes, slices.Concat(volume, volume), "one", "", "three"),
		section(guidOther, []byte("text"), "", "two", ""),
		section(guidStatic, wrap(slices.Concat(part(volume[:50]), part(volume[50:]))), "", "", ""),
	))
}

// makePFH makes an image with the header $PFH.
func makePFH(images ...[]byte) []byte {
	size := uint32(0xDC + 20*len(images))
	b := le.AppendUint32([]byte("$PFH\x01\x00\x00\x00"), size)
	b = le.AppendUint32(append(b, make([]byte, 8)...), uint32(len(images)))
	b = append(b, make([]byte, 0xDC-len(b))...)
	for _, im := range images {
		b = le.AppendUint32(append(b, 0, 0, 0, 0), uint32(len(im)))
		b = append(b, make([]byte, 12)...)
	}
	return append(b, bytes.Join(images, nil)...)
}

const golden = "testdata/files.golden"

// TestExtract holds the files of each image. The golden file holds what
// uefi-firmware-parser 1.16 writes. With -update, the test runs that program
// to write it.
func TestExtract(t *testing.T) {
	t.Parallel()
	if *update {
		var b strings.Builder
		for _, im := range images() {
			files, ok := program(t, im.data)
			if !ok {
				t.Fatal("expected uefi-firmware-parser to be installed, got: no program")
			}
			fmt.Fprintf(&b, "== %s\n%s", im.name, listing(files))
		}
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := os.WriteFile(golden, []byte(b.String()), 0o644); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	b, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var got strings.Builder
	for _, im := range images() {
		files, _ := Extract(im.data, noLZMA)
		fmt.Fprintf(&got, "== %s\n%s", im.name, listing(files))
	}
	want := strings.Split(string(b), "== ")
	for i, s := range strings.Split(got.String(), "== ") {
		if i >= len(want) || s != want[i] {
			t.Errorf("expected %q, got: %q", want[min(i, len(want)-1)], s)
		}
	}
}

var update = flag.Bool("update", false, "write the golden files")

// noLZMA is a decoder that takes no data.
func noLZMA([]byte, int) ([]byte, error) { return nil, errors.New("bad data") }

// program runs uefi-firmware-parser on data, and returns the files that it
// writes. It returns none when the program fails, and false when it is not
// installed.
func program(t *testing.T, data []byte) ([]File, bool) {
	t.Helper()
	if runtime.Compiler == "tinygo" {
		return nil, false
	}
	if _, err := exec.LookPath("uefi-firmware-parser"); err != nil {
		return nil, false
	}
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	if err := errors.Join(os.WriteFile(in, data, 0o644), os.Mkdir(out, 0o755)); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "uefi-firmware-parser", "-o.", "-q", "-e", in)
	cmd.Dir = out
	if cmd.Run() != nil {
		return nil, true
	}
	var files []File
	err := filepath.WalkDir(out, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err //nolint:wrapcheck // the test reports it
		}
		b, err := os.ReadFile(p)
		name, _ := filepath.Rel(out, p)
		files = append(files, File{filepath.ToSlash(name), b})
		return err //nolint:wrapcheck // the test reports it
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return files, true
}

// TestProgram compares the files of damaged images with those of
// uefi-firmware-parser.
func TestProgram(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 16))
	all := images()
	for i := range 40 {
		im := all[r.IntN(len(all))]
		b := slices.Clone(im.data)
		for range r.IntN(4) {
			b[r.IntN(len(b))] ^= 1 << r.IntN(8)
		}
		if r.IntN(4) == 0 {
			b = b[:r.IntN(len(b))]
		}
		want, ok := program(t, b)
		if !ok {
			t.Skip("uefi-firmware-parser is not installed")
		}
		files, err := Extract(b, noLZMA)
		if g, w := listing(files), listing(want); g != w {
			t.Errorf("copy %d of %s: expected %q, got: %q, %v", i, im.name, w, g, err)
		}
	}
}

// storeLZMA stands for the encoder of LZMA, which is in another module. It
// stores the data after the header, and decodeStored reads it.
func storeLZMA(data []byte) []byte {
	return append(le.AppendUint64([]byte{0x5D, 0, 0, 0x80, 0}, uint64(len(data))), data...)
}

func decodeStored(src []byte, _ int) ([]byte, error) { return src[13:], nil }

// TestLZMA holds the sections that need a decoder of LZMA. The gate of the
// extractors, in the test module, compares them with real LZMA data.
func TestLZMA(t *testing.T) {
	t.Parallel()
	leaf := storeLZMA(makeSection(0x10, []byte("lzma")))
	image := makeVolume(guidFFS2, makeFile(0x11, 7,
		makeGUIDSection(guidLZMA, nil, leaf),
		makeSection(1, []byte{8, 0, 0, 0, 2}, leaf),
	))
	files, err := Extract(image, decodeStored)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	const dir = "volume-0/file-11111111-1111-1111-1111-111111111111/"
	for _, name := range []string{dir + "section0/section0.pe", dir + "section1/section0.pe"} {
		i := slices.IndexFunc(files, func(f File) bool { return f.Name == name })
		if i < 0 || string(files[i].Data) != "lzma" {
			t.Errorf("expected %s with its text, got: %q", name, listing(files))
		}
	}
	none := func([]byte, int) ([]byte, error) { return nil, ErrNoLZMA }
	if files, err := Extract(image, none); len(files) > 0 || !errors.Is(err, ErrNoLZMA) {
		t.Errorf("expected %v, got: %d files, %v", ErrNoLZMA, len(files), err)
	}
}

// TestLimits holds the images that take too much work: a stack of volumes
// that is too deep for Python, a table of 2^32 entries, and a compressed
// section that decodes to 100 MB from a few bytes.
func TestLimits(t *testing.T) {
	t.Parallel()
	deep := []byte("text")
	for range 300 {
		deep = makeVolume(guidFFS2, makeFile(1, 1, deep))
	}
	table := makeME()
	le.PutUint32(table[20:], 0xFFFFFFFF)
	bomb := makeSection(1, []byte("\x00\x00\x00\x00\x01\x08\x00\x00\x00\x00\xE1\xF5\x05\x00\x00\x00\x00\x00\x00\x00\x00"))
	for name, b := range map[string][]byte{
		"deep":  deep,
		"table": table,
		"bombs": makeVolume(guidFFS2, makeFile(1, 7, bytes.Repeat(bomb, 50))),
	} {
		if files, err := Extract(b, noLZMA); err == nil || len(files) > 0 {
			t.Errorf("%s: expected an error, got: %d files", name, len(files))
		}
	}
}

func FuzzExtract(f *testing.F) {
	for _, im := range images() {
		if len(im.data) < 8000 {
			f.Add(im.data)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		files, err := Extract(b, noLZMA)
		if err != nil && len(files) > 0 {
			t.Fatalf("expected no files with an error, got: %d", len(files))
		}
		seen := map[string]bool{}
		for _, f := range files {
			if seen[f.Name] || f.Name == "" || f.Name != strings.Trim(path.Clean("/"+f.Name), "/") {
				t.Fatalf("expected a clean name that no other file has, got: %q", f.Name)
			}
			seen[f.Name] = true
		}
	})
}
