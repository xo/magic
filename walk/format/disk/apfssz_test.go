//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package disk

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"maps"
	"slices"
	"testing"

	"github.com/xo/magic/walk"
)

// apfsWriter writes a small APFS container for the tests.
type apfsWriter struct {
	blocks [][]byte
}

// apfsRecord is a record of a tree.
type apfsRecord struct{ key, val []byte }

// add adds a block that holds an object, whose number is oid or its block.
func (w *apfsWriter) add(oid uint64, typ, sub uint32, b []byte) uint64 {
	n := uint64(len(w.blocks))
	if oid == 0 {
		oid = n
	}
	binary.LittleEndian.PutUint64(b[8:], oid)
	binary.LittleEndian.PutUint64(b[16:], 1)
	binary.LittleEndian.PutUint32(b[24:], typ)
	binary.LittleEndian.PutUint32(b[28:], sub)
	apfsSign(b)
	w.blocks = append(w.blocks, b)
	return n
}

// apfsSign writes the checksum of an object.
func apfsSign(b []byte) {
	const m = 1<<32 - 1
	var s1, s2 uint64
	for i := 8; i < len(b); i += 4 {
		s1 = (s1 + uint64(binary.LittleEndian.Uint32(b[i:]))) % m
		s2 = (s2 + s1) % m
	}
	c1 := m - (s1+s2)%m
	binary.LittleEndian.PutUint64(b, (m-(s1+c1)%m)<<32|c1)
}

// data adds the blocks of a file, and returns the first one.
func (w *apfsWriter) data(b []byte) uint64 {
	n := uint64(len(w.blocks))
	for len(b) > 0 {
		c := make([]byte, apfsBlock)
		b = b[copy(c, b):]
		w.blocks = append(w.blocks, c)
	}
	return n
}

// apfsNode returns a node of a tree. A root ends with the count of the keys
// and of the nodes in the tree, and total is 0 for another node.
func apfsNode(fixed bool, level, total, nodes int, keys []apfsRecord) []byte {
	b := make([]byte, apfsBlock)
	flags, end, step := 0, len(b), 8
	if total > 0 {
		flags, end = btnRoot, end-btnInfo
		e := b[end:]
		if fixed {
			binary.LittleEndian.PutUint32(e, treePhysical)
			binary.LittleEndian.PutUint32(e[8:], 16)
			binary.LittleEndian.PutUint32(e[12:], 16)
		}
		binary.LittleEndian.PutUint32(e[4:], apfsBlock)
		binary.LittleEndian.PutUint64(e[24:], uint64(total))
		binary.LittleEndian.PutUint64(e[32:], uint64(nodes))
	}
	if level == 0 {
		flags |= btnLeaf
	}
	if fixed {
		flags, step = flags|btnFixed, 4
	}
	table := (len(keys)*step + 63) &^ 63
	binary.LittleEndian.PutUint16(b[btnFlags:], uint16(flags))
	binary.LittleEndian.PutUint16(b[btnLevel:], uint16(level))
	binary.LittleEndian.PutUint32(b[btnKeys:], uint32(len(keys)))
	binary.LittleEndian.PutUint16(b[btnTable+2:], uint16(table))
	k, v := 0, 0
	for i, r := range keys {
		copy(b[btnData+table+k:], r.key)
		v += len(r.val)
		copy(b[end-v:], r.val)
		e := b[btnData+i*step:]
		binary.LittleEndian.PutUint16(e, uint16(k))
		if fixed {
			binary.LittleEndian.PutUint16(e[2:], uint16(v))
		} else {
			binary.LittleEndian.PutUint16(e[2:], uint16(len(r.key)))
			binary.LittleEndian.PutUint16(e[4:], uint16(v))
			binary.LittleEndian.PutUint16(e[6:], uint16(len(r.val)))
		}
		k += len(r.key)
	}
	if btnData+table+k+v > end {
		panic("the node is full")
	}
	return b
}

// objectMap adds an object map, and returns its block.
func (w *apfsWriter) objectMap(objects map[uint64]uint64) uint64 {
	recs := make([]apfsRecord, 0, len(objects))
	for _, oid := range slices.Sorted(maps.Keys(objects)) {
		v := binary.LittleEndian.AppendUint32(make([]byte, 4), apfsBlock)
		recs = append(recs, apfsRecord{apfsNums(oid, 1), binary.LittleEndian.AppendUint64(v, objects[oid])})
	}
	b := make([]byte, apfsBlock)
	binary.LittleEndian.PutUint64(b[omapTreeOID:], w.add(0, 0x40000000|typeRoot, subMap, apfsNode(true, 0, len(recs), 1, recs)))
	return w.add(0, 0x40000000|typeMap, 0, b)
}

// apfsNums returns numbers of 64 bits.
func apfsNums(ns ...uint64) []byte {
	var b []byte
	for _, n := range ns {
		b = binary.LittleEndian.AppendUint64(b, n)
	}
	return b
}

// apfsTestFile is a file, a folder or a link of a test container.
type apfsTestFile struct {
	parent uint64 // the inode of its folder, or 0 for one with no name in a folder
	name   string
	mode   uint16
	data   []byte
	hole   int // the blocks of a hole before the data
	attrs  []apfsTestAttr
	packed uint64 // the size of a compressed file
}

// apfsTestAttr is an extended attribute, in the tree or in a stream.
type apfsTestAttr struct {
	name   string
	data   []byte
	stream bool
}

// apfsFirst is the inode of the first file of a test volume.
const apfsFirst = 16

// volume adds a volume with files, and returns the block of its superblock.
func (w *apfsWriter) volume(oid uint64, files ...apfsTestFile) uint64 {
	const root = 1028
	recs := make([]apfsRecord, 0, 4*len(files))
	add := func(kind, id uint64, key, val []byte) {
		recs = append(recs, apfsRecord{append(apfsNums(kind<<60|id), key...), val})
	}
	text := func(s string) []byte {
		b := binary.LittleEndian.AppendUint16(nil, uint16(len(s)+1))
		return append(append(b, s...), 0)
	}
	inode := func(id uint64, f *apfsTestFile, size uint64) {
		b := append(apfsNums(f.parent, id), make([]byte, 76)...)
		if f.packed != 0 {
			binary.LittleEndian.PutUint64(b[48:], inoHasSize)
			binary.LittleEndian.PutUint32(b[68:], inoCompressed)
		}
		binary.LittleEndian.PutUint16(b[80:], f.mode)
		binary.LittleEndian.PutUint64(b[84:], f.packed)
		name := append([]byte(f.name), 0)
		count, fields := uint16(1), []byte{xfName, 2, byte(len(name)), 0}
		data := slices.Concat(name, make([]byte, (8-len(name)%8)%8))
		if f.packed == 0 {
			count, fields = 2, append(fields, xfDstream, 0x20, 40, 0)
			data = append(append(data, apfsNums(size)...), make([]byte, 32)...)
		}
		b = binary.LittleEndian.AppendUint16(b, count)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(data)))
		add(recInode, id, nil, slices.Concat(b, fields, data))
	}
	extents := func(id uint64, hole int, data []byte) {
		at := uint64(hole) * apfsBlock
		if hole > 0 {
			add(recExtent, id, apfsNums(0), apfsNums(at, 0, 0))
		}
		if len(data) > 0 {
			add(recExtent, id, apfsNums(at), apfsNums(uint64(len(data)+apfsBlock-1)&^(apfsBlock-1), w.data(data), 0))
		}
	}
	entry := func(id uint64, f *apfsTestFile) {
		key := binary.LittleEndian.AppendUint32(nil, uint32(len(f.name)+1))
		val := binary.LittleEndian.AppendUint16(apfsNums(id, 0), f.mode>>12)
		add(recDir, f.parent, append(append(key, f.name...), 0), val)
	}
	entry(inoRoot, &apfsTestFile{parent: 1, name: "root", mode: modeDir})
	inode(inoRoot, &apfsTestFile{parent: 1, name: "root", mode: modeDir | 0o755}, 0)
	stream := uint64(1000)
	for i, f := range files {
		id := uint64(apfsFirst + i)
		if f.parent != 0 {
			entry(id, &f)
		}
		inode(id, &f, uint64(f.hole)*apfsBlock+uint64(len(f.data)))
		for _, t := range f.attrs {
			val := binary.LittleEndian.AppendUint16([]byte{2, 0}, uint16(len(t.data)))
			val = append(val, t.data...)
			if t.stream {
				val = append([]byte{1, 0, 48, 0}, apfsNums(stream, uint64(len(t.data)), 0, 0, 0, 0)...)
				extents(stream, 0, t.data)
				stream++
			}
			add(recXattr, id, text(t.name), val)
		}
		extents(id, f.hole, f.data)
	}
	slices.SortStableFunc(recs, func(a, b apfsRecord) int {
		x, y := binary.LittleEndian.Uint64(a.key), binary.LittleEndian.Uint64(b.key)
		return cmp.Or(cmp.Compare(x<<4, y<<4), cmp.Compare(x>>60, y>>60))
	})
	objects := map[uint64]uint64{}
	var index []apfsRecord
	for leaf := range slices.Chunk(recs, 15) {
		id := uint64(root + 1 + len(index))
		objects[id] = w.add(id, typeNode, subFiles, apfsNode(false, 0, 0, 0, leaf))
		index = append(index, apfsRecord{leaf[0].key, apfsNums(id)})
	}
	objects[root] = w.add(root, typeRoot, subFiles, apfsNode(false, 1, len(recs), len(index)+1, index))
	b := make([]byte, apfsBlock)
	copy(b[objSize:], "APSB")
	binary.LittleEndian.PutUint64(b[fsIncompat:], 1)
	binary.LittleEndian.PutUint64(b[fsOmapOID:], w.objectMap(objects))
	binary.LittleEndian.PutUint64(b[fsTreeOID:], root)
	binary.LittleEndian.PutUint64(b[264:], 1) // not encrypted
	copy(b[fsName:], "Test")
	return w.add(oid, typeVolume, 0, b)
}

// apfsImage writes a container with a volume for each list of files.
func apfsImage(volumes ...[]apfsTestFile) []byte {
	const first = 1026
	w := &apfsWriter{blocks: [][]byte{make([]byte, apfsBlock)}}
	sb := w.blocks[0]
	objects := map[uint64]uint64{}
	for i, files := range volumes {
		oid := uint64(first + i)
		objects[oid] = w.volume(oid, files...)
		binary.LittleEndian.PutUint64(sb[nxFSOID+8*i:], oid)
	}
	omap := w.objectMap(objects)
	copy(sb[objSize:], "NXSB")
	binary.LittleEndian.PutUint32(sb[nxBlockSize:], apfsBlock)
	binary.LittleEndian.PutUint64(sb[nxBlockCount:], uint64(len(w.blocks)))
	binary.LittleEndian.PutUint64(sb[64:], 2)
	binary.LittleEndian.PutUint64(sb[nxOmapOID:], omap)
	binary.LittleEndian.PutUint32(sb[nxMax:], uint32(max(len(volumes), 1)))
	binary.LittleEndian.PutUint64(sb[8:], 1)
	binary.LittleEndian.PutUint64(sb[16:], 1)
	binary.LittleEndian.PutUint32(sb[24:], 0x80000000|typeSuper)
	apfsSign(sb)
	return bytes.Join(w.blocks, nil)
}

// apfsPacked returns the attributes of a file that is compressed as kind
// says. The data is in the attribute, or in blocks in the resource fork.
func apfsPacked(kind uint32, data []byte) []apfsTestAttr {
	head := binary.LittleEndian.AppendUint32([]byte("fpmc"), kind)
	head = binary.LittleEndian.AppendUint64(head, uint64(len(data)))
	pack := func(b []byte) []byte {
		switch kind {
		case cmpZlib, cmpZlibFork:
			var z bytes.Buffer
			w := zlib.NewWriter(&z)
			if _, err := w.Write(b); err != nil {
				panic(err)
			}
			if err := w.Close(); err != nil {
				panic(err)
			}
			return z.Bytes()
		case cmpPlain:
			return append([]byte{cmpPlainMark}, b...)
		}
		return append([]byte{6}, b...) // stored, for LZVN
	}
	if kind%2 == 1 {
		return []apfsTestAttr{{name: "com.apple.decmpfs", data: append(head, pack(data)...)}}
	}
	var blocks [][]byte
	for b := range slices.Chunk(data, cmpBlock) {
		blocks = append(blocks, pack(b))
	}
	var fork []byte
	if at := uint32(4 * (len(blocks) + 1)); kind == cmpLZVNFork {
		fork = binary.LittleEndian.AppendUint32(fork, at)
		for _, b := range blocks {
			at += uint32(len(b))
			fork = binary.LittleEndian.AppendUint32(fork, at)
		}
		fork = append(fork, bytes.Join(blocks, nil)...)
	} else {
		res := binary.LittleEndian.AppendUint32(nil, uint32(len(blocks)))
		at := 4 + 8*len(blocks)
		for _, b := range blocks {
			res = binary.LittleEndian.AppendUint32(res, uint32(at))
			res = binary.LittleEndian.AppendUint32(res, uint32(len(b)))
			at += len(b)
		}
		res = append(res, bytes.Join(blocks, nil)...)
		fork = make([]byte, 256)
		binary.BigEndian.PutUint32(fork, 256)
		binary.BigEndian.PutUint32(fork[4:], uint32(260+len(res)))
		binary.BigEndian.PutUint32(fork[8:], uint32(4+len(res)))
		binary.BigEndian.PutUint32(fork[12:], 50)
		fork = binary.BigEndian.AppendUint32(fork, uint32(len(res)))
		fork = append(append(fork, res...), make([]byte, 50)...)
	}
	// The attributes are in the order of their names.
	return []apfsTestAttr{{name: "com.apple.ResourceFork", data: fork, stream: true}, {name: "com.apple.decmpfs", data: head}}
}

// apfsSample returns the files of the sample, and what 7z writes for them.
func apfsSample() ([]apfsTestFile, map[string]string) {
	text := bytes.Repeat([]byte("a line of text in a file\n"), 3000)
	const file = modeRegular | 0o644
	files := []apfsTestFile{
		{parent: inoRoot, name: "folder", mode: modeDir | 0o755},
		{parent: apfsFirst, name: "hello.txt", mode: modeRegular | 0o755, data: []byte("hello\n"), attrs: []apfsTestAttr{{name: "user.note", data: []byte("a note")}}},
		{parent: inoRoot, name: "empty", mode: file},
		{parent: inoRoot, name: "link", mode: modeLink | 0o755, attrs: []apfsTestAttr{{name: "com.apple.fs.symlink", data: []byte("folder/hello.txt\x00")}}},
		{parent: apfsFirst, name: "up", mode: modeLink | 0o755, attrs: []apfsTestAttr{{name: "com.apple.fs.symlink", data: []byte("../empty\x00")}}},
		{parent: inoRoot, name: "hole", mode: file, hole: 1, data: []byte("end")},
		{parent: inoRoot, name: "zlib", mode: file, packed: 100, attrs: apfsPacked(cmpZlib, text[:100])},
		{parent: inoRoot, name: "zlib-fork", mode: file, packed: uint64(len(text)), attrs: apfsPacked(cmpZlibFork, text)},
		{parent: inoRoot, name: "lzvn", mode: file, packed: 100, attrs: apfsPacked(cmpLZVN, text[:100])},
		{parent: inoRoot, name: "lzvn-fork", mode: file, packed: 5000, attrs: apfsPacked(cmpLZVNFork, text[:5000])},
		{parent: inoRoot, name: "plain", mode: file, packed: 100, attrs: apfsPacked(cmpPlain, text[:100])},
		{parent: inoRoot, name: "lzfse", mode: file, packed: 100, attrs: apfsPacked(11, text[:100])},
		{name: "lost", mode: file, data: []byte("lost\n")},
	}
	want := map[string]string{
		"folder": "folder", "folder/hello.txt": "hello\n", "folder/hello.txt:user.note": "a note", "folder/up": "",
		"empty": "", "link": "-> folder/hello.txt",
		"zlib": string(text[:100]), "zlib-fork": string(text), "lzvn": string(text[:100]), "lzvn-fork": string(text[:5000]),
		"plain": string(text[:100]), "lzfse": "", "lzfse:com.apple.decmpfs": string(apfsPacked(11, text[:100])[0].data),
		"node28.lost": "lost\n",
	}
	return files, want
}

// diskMembers returns what the walker extracts from the first match of the
// format in b.
func diskMembers(t *testing.T, b []byte, format string) map[string]string {
	t.Helper()
	got := map[string]string{}
	for e, err := range walk.WalkBytes(context.Background(), b, walk.WithFormats(format)) {
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for m, err := range e.Members(context.Background()) {
			if err != nil {
				return nil
			}
			switch {
			case m.Mode.IsDir():
				got[m.Name] = "folder"
			case m.Mode&fs.ModeSymlink != 0:
				got[m.Name] = "-> " + m.Link
			default:
				r, err := m.Open()
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				c, err := io.ReadAll(r)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				got[m.Name] = string(c)
			}
		}
		break
	}
	return got
}

// compareMembers fails when the walker did not extract what want holds.
func compareMembers(t *testing.T, got, want map[string]string) {
	t.Helper()
	for name, w := range want {
		if g, ok := got[name]; !ok || g != w {
			t.Errorf("%s: expected %d bytes, got: %d (%t)", name, len(w), len(g), ok)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("expected no file %q, got: %d bytes", name, len(got[name]))
		}
	}
}

func TestAPFSFiles(t *testing.T) {
	t.Parallel()
	files, want := apfsSample()
	one := apfsImage(files)
	// 7z reads the block 0 for a hole.
	want["hole"] = string(one[:apfsBlock]) + "end"
	compareMembers(t, diskMembers(t, one, "apfs"), want)

	hello := []apfsTestFile{{parent: inoRoot, name: "a:b/c", mode: modeRegular, data: []byte("one")}}
	two := apfsImage(hello, hello)
	compareMembers(t, diskMembers(t, two, "apfs"), map[string]string{
		"Volume1": "folder", "Volume1/a:b_c": "one", "Volume2": "folder", "Volume2/a:b_c": "one",
	})

	// 7z opens no container with a fault in an object that it reads.
	for n := range len(two) / apfsBlock {
		b := bytes.Clone(two)
		b[n*apfsBlock+200] ^= 1
		if got := diskMembers(t, b, "apfs"); len(got) != 0 && bytes.Count(two[n*apfsBlock:][:apfsBlock], []byte("one")) != 1 {
			t.Errorf("block %d: expected no files, got: %v", n, got)
		}
	}
}

func FuzzAPFS(f *testing.F) {
	files, _ := apfsSample()
	f.Add(apfsImage(files), uint32(0), byte(0))
	f.Add(apfsImage(files[:3], files[:2]), uint32(5000), byte(1))
	f.Fuzz(func(_ *testing.T, b []byte, at uint32, x byte) {
		if len(b) < apfsBlock || len(b) > 1<<20 {
			return
		}
		b = bytes.Clone(b)
		b[int(at)%len(b)] ^= x
		// The checksums are right, so that the reader gets to the records.
		for i := 0; i+apfsBlock <= len(b); i += apfsBlock {
			if typ := binary.LittleEndian.Uint32(b[i+24:]) & 0xFFFF; typ > 0 && typ < 16 {
				apfsSign(b[i : i+apfsBlock])
			}
		}
		n := 0
		for e, err := range walk.WalkBytes(context.Background(), b, walk.WithFormats("apfs")) {
			if err != nil {
				return
			}
			for _, err := range e.Members(context.Background()) {
				if n++; n > 1000 || err != nil {
					return
				}
			}
		}
	})
}
