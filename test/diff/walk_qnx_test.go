package diff

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
	"github.com/xo/magic/walk"
)

// qnxFile is one directory entry of an image that TestWalkQNX writes.
type qnxFile struct {
	path   string
	mode   uint32
	data   []byte
	target string
	rdev   uint32
	hidden bool // an entry with an inode of 0
}

// qnxImage is an image that TestWalkQNX writes.
type qnxImage struct {
	files    []qnxFile
	big      bool
	compress string // "bare", or the kind of a bootable image
	declared int    // what the size of the file system in the header adds to the real one, or -1 for a size of 0
	before   string // bytes of the file system before its header
	after    string // bytes of the file system after its end
	program  string // the bytes of the startup program
}

// TestWalkQNX writes images of QNX IFS: bare images, and bootable images
// whose file system is stored, or compressed with zlib, gzip, LZO and UCL, in
// both orders of bytes. For each one, and for copies with bytes changed or cut, the
// walker gives the matches and the files of binwalk-ng.
func TestWalkQNX(t *testing.T) {
	t.Parallel()
	bw := oracle.OpenBinwalk(t)
	rng := rand.New(rand.NewPCG(0x716e78, 0x696673))
	noise := make([]byte, 3000)
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	text := lzText(t, 100<<10)
	file := func(name string, b []byte) qnxFile { return qnxFile{path: name, mode: 0o100644, data: b} }
	plain := []qnxFile{
		{mode: 0o040755},
		{path: "bin", mode: 0o040755},
		{path: "bin/ksh", mode: 0o100755, data: text},
		{path: "bin/sh", mode: 0o120777, target: "ksh"},
		{path: "sh", mode: 0o120777, target: "/bin/ksh"},
		{path: "etc/conf", mode: 0o100640, data: noise},
		{path: "empty", mode: 0o100644},
		{path: "dev/null", mode: 0o020666, rdev: 0x0C02},
		{path: "dev/hd0", mode: 0o060600, rdev: 0xFFFF},
		{path: "dev/pipe", mode: 0o010600},
		{path: "dev/sem", mode: 0o050600, rdev: 0x1403},
		{path: "dev/sock", mode: 0o140600},
		{path: "gone", mode: 0o100644, data: noise[:5], hidden: true},
	}
	trees := map[string][]qnxFile{
		"plain":          plain,
		"no file":        nil,
		"only folder":    {{path: "a", mode: 0o040755}},
		"folder last":    {file("a/b", noise[:9]), {path: "a", mode: 0o040500}},
		"only empty":     {file("a", nil)},
		"twice":          {file("a", noise[:9]), file("a", noise[:9])},
		"under a file":   {file("a", noise[:9]), file("a/b", noise[:9])},
		"through a link": {{path: "d", mode: 0o040755}, {path: "l", mode: 0o120777, target: "d"}, file("l/x", noise[:9])},
		// The link that binwalk-ng makes for a relative target above the
		// root depends on its output folder, so no tree here has one.
		"link above":      {{path: "l", mode: 0o120777, target: "/../../etc"}, file("l/x", noise[:9])},
		"link to nothing": {{path: "l", mode: 0o120777}, file("x", noise[:9])},
		"not utf-8":       {file("a\xff\xffb", noise[:9]), {path: "c\xe2\x82", mode: 0o120777, target: "\xff"}},
		"set uid":         {{path: "su", mode: 0o104711, data: noise[:9]}},
		"unknown type":    {{path: "x", mode: 0o030644}},
	}
	for _, name := range []string{"../../up", "/abs/file", "a/../../b", "./c//d", "file/", "a/b/..", "a/.", ".", "", "a//"} {
		trees[fmt.Sprintf("name %q", name)] = []qnxFile{file("first", noise[:9]), file(name, noise[:9])}
	}

	var inputs []corpus.Input
	add := func(name string, img qnxImage) {
		b := img.bytes(t)
		inputs = append(inputs,
			corpus.Input{Name: name, Data: b},
			corpus.Input{Name: name + " and more", Data: slices.Concat(noise[:777], b, noise)})
	}
	for _, big := range []bool{false, true} {
		for _, c := range []string{"bare", "none", "zlib", "gzip", "gzips", "lzo", "ucl"} {
			name := fmt.Sprintf("%s big=%v", c, big)
			add(name, qnxImage{files: plain, big: big, compress: c})
			if c == "bare" {
				continue
			}
			fake := "imagefs\x00 imagefs" + strings.Repeat("\x00", 100)
			add(name+" size 0", qnxImage{files: plain, big: big, compress: c, declared: -1})
			add(name+" size over", qnxImage{files: plain, big: big, compress: c, declared: 8})
			add(name+" more", qnxImage{files: plain, big: big, compress: c, after: "more data"})
			add(name+" false header", qnxImage{files: plain, big: big, compress: c, before: fake, program: fake})
			add(name+" two", qnxImage{files: plain, big: big, compress: c,
				before: string(qnxImage{files: trees["unknown type"], big: big, compress: "bare"}.bytes(t))})
		}
	}
	for _, name := range sortedNames(trees) {
		for _, c := range []string{"bare", "lzo", "ucl"} {
			add(c+" "+name, qnxImage{files: trees[name], compress: c})
		}
	}
	for _, in := range slices.Clone(inputs) {
		for i := range 4 {
			b := slices.Clone(in.Data)
			// Half of the copies change the headers and the entries only.
			n := len(b)
			if i%2 == 0 {
				n = min(n, 1024)
			}
			for range 1 + rng.IntN(3) {
				b[rng.IntN(n)] = byte(rng.Uint32())
			}
			inputs = append(inputs, corpus.Input{Name: fmt.Sprintf("%s~%d", in.Name, i), Data: b})
		}
		n := rng.IntN(len(in.Data))
		inputs = append(inputs, corpus.Input{Name: fmt.Sprintf("%s[:%d]", in.Name, n), Data: in.Data[:n:n]})
	}

	dir := t.TempDir()
	names := []string{"qnx_ifs"}
	var mu sync.Mutex
	differ, extracted := 0, 0
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range jobs {
				in := inputs[i]
				msgs := []string{walkCompare(bw, dir, i, in, names, false), extractCompare(bw, dir, i, in, names)}
				files := false
				for e, err := range walk.WalkBytes(context.Background(), in.Data, walk.WithFormats(names...)) {
					if err != nil {
						break // walkCompare reports it
					}
					for _, err := range e.Members(context.Background()) {
						files = files || err == nil
					}
				}
				mu.Lock()
				if files {
					extracted++
				}
				for _, msg := range msgs {
					if msg == "" {
						continue
					}
					if differ++; differ <= 20 {
						t.Error(msg)
					}
				}
				mu.Unlock()
			}
		})
	}
	for i := range inputs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if extracted < len(inputs)/3 {
		t.Errorf("expected a third of %d inputs to extract, got: %d", len(inputs), extracted)
	}
	t.Logf("%d inputs, %d extractions with files, %d differ", len(inputs), extracted, differ)
}

// sortedNames returns the keys of trees in order.
func sortedNames(trees map[string][]qnxFile) []string {
	names := make([]string, 0, len(trees))
	for name := range trees {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// bytes writes the image.
func (img qnxImage) bytes(t *testing.T) []byte {
	t.Helper()
	var order binary.AppendByteOrder = binary.LittleEndian
	if img.big {
		order = binary.BigEndian
	}
	fs := img.filesystem(order)
	if img.compress == "bare" {
		return fs
	}
	size := len(fs) + len(img.before) + img.declared
	if img.declared < 0 {
		size = 0
	}
	fs = slices.Concat([]byte(img.before), fs, []byte(img.after))
	var flags byte
	stored := fs
	var buf bytes.Buffer
	deflate := func(w io.WriteCloser, b []byte) {
		if _, err := w.Write(b); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		stored = buf.Bytes()
	}
	switch img.compress {
	case "zlib":
		flags = 0x04
		deflate(zlib.NewWriter(&buf), fs)
	case "gzip":
		flags = 0x04
		w := gzip.NewWriter(&buf)
		w.Name, w.Comment, w.Extra = "ifs", "a comment", []byte("extra")
		deflate(w, fs)
	case "gzips":
		flags = 0x04
		for c := range slices.Chunk(fs, len(fs)/3+1) {
			deflate(gzip.NewWriter(&buf), c)
		}
	case "lzo", "ucl":
		flags = 0x08
		pack := lzo1x
		if img.compress == "ucl" {
			flags = 0x0C
			pack = nrv2b
		}
		stored = nil
		for c := range slices.Chunk(fs, 48<<10) {
			b := pack(c)
			stored = append(binary.BigEndian.AppendUint16(stored, uint16(len(b))), b...)
		}
		stored = append(stored, 0, 0)
	}
	if img.big {
		flags |= 0x02
	}

	const headerSize = 256
	program := img.program + strings.Repeat("\x90", 64)
	h := order.AppendUint32(nil, 0x00FF7EEB)
	h = order.AppendUint16(h, 1)
	h = append(h, flags, 0)
	h = order.AppendUint16(h, headerSize)
	h = order.AppendUint16(h, 40) // the machine
	for _, v := range []int{0x1000, 0, 0x1000, 0x1000, 0x1000, headerSize + len(program), headerSize + len(program) + len(stored), 0x2000, size} {
		h = order.AppendUint32(h, uint32(v))
	}
	h = append(h, make([]byte, headerSize-len(h))...)
	return slices.Concat(h, []byte(program), stored)
}

// filesystem writes the header, the directory entries and the data of the
// files.
func (img qnxImage) filesystem(order binary.AppendByteOrder) []byte {
	const (
		headerSize = 88
		mount      = "/proc/boot\x00\x00"
	)
	// The size of the entries is the same for each offset of the data.
	var dir, data []byte
	for dataAt := 0; ; {
		dir, data = nil, nil
		for i, f := range img.files {
			var body []byte
			switch f.mode & 0o170000 {
			case 0o100000:
				body = order.AppendUint32(body, uint32(dataAt+len(data)))
				body = order.AppendUint32(body, uint32(len(f.data)))
				data = append(data, f.data...)
			case 0o120000:
				body = order.AppendUint16(body, uint16(len(f.path)+1))
				body = order.AppendUint16(body, uint16(len(f.target)))
			case 0o040000:
			default:
				body = order.AppendUint32(body, 1)
				body = order.AppendUint32(body, f.rdev)
			}
			body = append(body, f.path+"\x00"+f.target+"\x00"...)
			body = append(body, make([]byte, -len(body)&3)...)
			ino := uint32(i + 1)
			if f.hidden {
				ino = 0
			}
			dir = order.AppendUint16(dir, uint16(24+len(body)))
			dir = order.AppendUint16(dir, 0)
			for _, v := range []uint32{ino, f.mode, 0, 0, 1700000000} {
				dir = order.AppendUint32(dir, v)
			}
			dir = append(dir, body...)
		}
		dir = append(dir, 0, 0, 0, 0)
		if at := headerSize + len(mount) + len(dir); at != dataAt {
			dataAt = at
			continue
		}
		break
	}
	h := []byte("imagefs\x02")
	if img.big {
		h[7] |= 1
	}
	dirEnd := headerSize + len(mount) + len(dir)
	size := (dirEnd+len(data)+3)&^3 + 4
	for _, v := range []int{size, dirEnd, headerSize + len(mount)} {
		h = order.AppendUint32(h, uint32(v))
	}
	h = append(h, make([]byte, headerSize-len(h))...)
	b := slices.Concat(h, []byte(mount), dir, data)
	return append(b, make([]byte, size-len(b))...)
}

// nrv2b is a small compressor of NRV2B for the tests, as
// the one of the tests of compress/ucl. It finds each match by
// the last place of its first 3 bytes, and by the distance of the last match.
func nrv2b(data []byte) []byte {
	var out []byte
	slot, left := 0, 0
	bit := func(v int) {
		if left == 0 {
			slot, left = len(out), 8
			out = append(out, 0)
		}
		left--
		out[slot] |= byte(v&1) << left
	}
	// number writes the bits of v after the first one. Each has a flag bit,
	// which is 1 at the last one.
	number := func(v int) {
		for i := bits.Len(uint(v)) - 2; i >= 0; i-- {
			bit(v >> i)
			if i == 0 {
				bit(1)
			} else {
				bit(0)
			}
		}
	}
	match := func(i, dist int) int {
		n := 0
		for dist <= i && i+n < len(data) && data[i+n] == data[i+n-dist] {
			n++
		}
		return n
	}
	seen := map[[3]byte]int{}
	last := 1
	for i := 0; i < len(data); {
		dist, n := last, match(i, last)
		if i+3 <= len(data) {
			key := [3]byte(data[i:])
			if j, ok := seen[key]; ok && match(i, i-j) > n+1 {
				dist, n = i-j, match(i, i-j)
			}
			seen[key] = i
		}
		size := n - 1
		if dist > 0x0D00 {
			size--
		}
		if size < 1 {
			bit(1)
			out = append(out, data[i])
			i++
			continue
		}
		bit(0)
		if dist == last {
			number(2)
		} else {
			number((dist-1)>>8 + 3)
			out = append(out, byte(dist-1))
			last = dist
		}
		if size <= 3 {
			bit(size >> 1)
			bit(size)
		} else {
			bit(0)
			bit(0)
			number(size - 2)
		}
		i += n
	}
	bit(0)
	number(0xFFFFFF + 3)
	return append(out, 0xFF)
}
