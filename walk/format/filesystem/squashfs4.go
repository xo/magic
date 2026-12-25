//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package filesystem

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"

	"github.com/xo/magic/compress"
	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/internal/lz4"
	"github.com/xo/magic/walk/internal/lzo"
)

// The errors of the reader of SquashFS.
var (
	errSquashFS    = errors.New("squashfs: the image is not valid")
	errCompression = errors.New("squashfs: no decoder for the compression of the image")
)

// sqfs reads a SquashFS 4.0 image, in either byte order. squashfs3.go reads
// the versions before 4.0.
type sqfs struct {
	img        []byte
	order      binary.ByteOrder
	blockSize  int
	comp       int
	flags      int
	inodeTable int
	dirTable   int
	fragTable  int
	idTable    int
	inodeCount int
	fragCount  int
	idCount    int
	rootRef    uint64

	visits int               // the inodes read, which stops a loop of folders
	bad    map[int]bool      // the blocks of data that no decompressor decodes
	seen   map[uint32]bool   // the numbers of the folders
	links  map[uint32]*link4 // the numbers of the inodes that are not folders
	others *sqfs3            // the decompressors of sasquatch, for a block that comp does not decode
}

// link4 is the first inode with a number, and whether sasquatch wrote it.
type link4 struct {
	in *inode
	ok bool
}

// The flags of the superblock that the reader uses.
const (
	sqfsCheck       = 0x0004
	sqfsCompOptions = 0x0400
)

// newSqfs reads the superblock of the image at the start of img.
func newSqfs(img []byte) (*sqfs, error) {
	if len(img) < 96 {
		return nil, errSquashFS
	}
	var order binary.ByteOrder = binary.LittleEndian
	switch string(img[:4]) {
	case "hsqs":
	case "sqsh":
		order = binary.BigEndian
	default:
		return nil, errSquashFS
	}
	if order.Uint16(img[28:]) != 4 {
		return nil, errSquashFS
	}
	s := &sqfs{
		bad:        map[int]bool{},
		seen:       map[uint32]bool{},
		links:      map[uint32]*link4{},
		img:        img,
		order:      order,
		blockSize:  int(order.Uint32(img[12:])),
		inodeCount: int(order.Uint32(img[4:])),
		fragCount:  int(order.Uint32(img[16:])),
		idCount:    int(order.Uint16(img[26:])),
		comp:       int(order.Uint16(img[20:])),
		flags:      int(order.Uint16(img[24:])),
		rootRef:    order.Uint64(img[32:]),
		idTable:    int(order.Uint64(img[48:])),
		inodeTable: int(order.Uint64(img[64:])),
		dirTable:   int(order.Uint64(img[72:])),
		fragTable:  int(order.Uint64(img[80:])),
	}
	if s.blockSize <= 0 || s.blockSize > 1<<20 {
		return nil, errSquashFS
	}
	if err := s.checkTables(img[:96]); err != nil {
		return nil, err
	}
	return s, nil
}

// decompress decodes one block of the image, of at most limit bytes. When
// the decompressor of the superblock fails, sasquatch tries its others, so a
// damaged block can give data that is not the data of the file.
func (s *sqfs) decompress(b []byte, limit int) ([]byte, error) {
	names := [...]int{1: sqGzip, 2: sqLZMA, 3: sqLZO, 4: sqXZ, 5: sqLZ4, 6: sqZstd}
	if s.comp <= 0 || s.comp >= len(names) {
		return nil, errCompression
	}
	if s.others == nil {
		s.others = &sqfs3{first: names[s.comp], detected: names[s.comp]}
	}
	var err error
	if s.others.detected == s.others.first {
		var out []byte
		if out, err = s.decode(b, limit); err == nil || errors.Is(err, errCompression) {
			return out, err
		}
	}
	if out, ok := s.others.uncompress(b, limit); ok {
		return out, nil
	}
	if err == nil {
		err = errSquashFS
	}
	return nil, err
}

// decode decodes a block with the decompressor of the superblock.
func (s *sqfs) decode(b []byte, limit int) ([]byte, error) {
	var out []byte
	var err error
	switch s.comp {
	case 1:
		var r io.ReadCloser
		if r, err = zlib.NewReader(bytes.NewReader(b)); err == nil {
			out, err = io.ReadAll(io.LimitReader(r, int64(limit)+1))
		}
	case 2, 4, 6:
		m := map[int]compress.Method{2: compress.LZMA, 4: compress.XZ, 6: compress.Zstd}[s.comp]
		dec, ok := compress.LookupStream(m)
		if !ok {
			return nil, errCompression
		}
		var buf bytes.Buffer
		_, err = dec(b, &buf)
		out = buf.Bytes()
	case 3:
		out, err = lzo.Decode(b, limit)
	case 5:
		out, err = lz4.Block(b, limit)
	default:
		return nil, errCompression
	}
	if err != nil {
		return nil, fmt.Errorf("squashfs: %w", err)
	}
	if len(out) > limit {
		return nil, errSquashFS
	}
	return out, nil
}

// meta reads metadata: blocks of at most 8 KiB, each after a header of 16
// bits whose top bit is set when the block is not compressed.
type meta struct {
	s   *sqfs
	pos int    // the header of the next block, in the image
	buf []byte // what is left of the current block
}

func (s *sqfs) meta(block, offset int) (*meta, error) {
	m := &meta{s: s, pos: block}
	if _, err := m.read(offset); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *meta) read(n int) ([]byte, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		if len(m.buf) == 0 {
			b, next, err := m.s.metaBlock(m.pos)
			if err != nil {
				return nil, err
			}
			m.pos = next
			if len(b) == 0 {
				return nil, errSquashFS
			}
			m.buf = b
		}
		k := min(n-len(out), len(m.buf))
		out = append(out, m.buf[:k]...)
		m.buf = m.buf[k:]
	}
	return out, nil
}

// inode is what the reader takes from an inode.
type inode struct {
	typ        int
	mode       int
	number     uint32
	start      int // a folder: its block in the table of folders; a file: its first block
	offset     int // a folder: its offset in that block
	size       int
	frag       uint32
	fragOffset int
	blocks     []uint32
	target     string
	major      int
	minor      int
}

// The basic and the extended types of inode.
const (
	sqDir = iota + 1
	sqFile
	sqSymlink
	sqBlock
	sqChar
	sqFIFO
	sqSocket
)

// inode reads the inode that ref names: the block in the table of inodes, and
// the offset in it.
func (s *sqfs) inode(ref uint64) (*inode, error) {
	if s.visits++; s.visits > len(s.img)/8+16 {
		return nil, errSquashFS
	}
	m, err := s.meta(s.inodeTable+int(uint32(ref>>16)), int(ref&0xFFFF))
	if err != nil {
		return nil, err
	}
	h, err := m.read(16)
	if err != nil {
		return nil, err
	}
	o := s.order
	if err := s.checkInode(h); err != nil {
		return nil, err
	}
	in := &inode{typ: int(o.Uint16(h)), mode: int(o.Uint16(h[2:])), number: o.Uint32(h[12:])}
	u32 := func(n int) ([]uint32, error) {
		b, err := m.read(4 * n)
		if err != nil {
			return nil, err
		}
		v := make([]uint32, n)
		for i := range v {
			v[i] = o.Uint32(b[4*i:])
		}
		return v, nil
	}
	switch in.typ {
	case 1: // folder
		b, err := m.read(16)
		if err != nil {
			return nil, err
		}
		in.start, in.size, in.offset = int(o.Uint32(b)), int(o.Uint16(b[8:])), int(o.Uint16(b[10:]))
	case 8: // extended folder
		b, err := m.read(24)
		if err != nil {
			return nil, err
		}
		in.typ = sqDir
		in.size, in.start, in.offset = int(o.Uint32(b[4:])), int(o.Uint32(b[8:])), int(o.Uint16(b[18:]))
	case 2: // file
		b, err := m.read(16)
		if err != nil {
			return nil, err
		}
		in.start, in.frag, in.fragOffset, in.size = int(o.Uint32(b)), o.Uint32(b[4:]), int(o.Uint32(b[8:])), int(o.Uint32(b[12:]))
	case 9: // extended file
		b, err := m.read(40)
		if err != nil {
			return nil, err
		}
		in.typ = sqFile
		in.start, in.size = int(o.Uint64(b)), int(o.Uint64(b[8:]))
		in.frag, in.fragOffset = o.Uint32(b[28:]), int(o.Uint32(b[32:]))
	case 3, 10: // link
		b, err := m.read(8)
		if err != nil {
			return nil, err
		}
		n := int(o.Uint32(b[4:]))
		if n > 4096 {
			return nil, errSquashFS
		}
		t, err := m.read(n)
		if err != nil {
			return nil, err
		}
		// The target ends at the first NUL, as every C string.
		t, _, _ = bytes.Cut(t, []byte{0})
		in.typ, in.target = sqSymlink, string(t)
	case 4, 5, 11, 12: // device
		b, err := m.read(8)
		if err != nil {
			return nil, err
		}
		rdev := int(o.Uint32(b[4:]))
		in.major, in.minor = (rdev>>8)&0xFFF, (rdev&0xFF)|((rdev>>12)&0xFFF00)
		in.typ = map[int]int{4: sqBlock, 5: sqChar, 11: sqBlock, 12: sqChar}[in.typ]
	case 6, 7, 13, 14:
		in.typ = map[int]int{6: sqFIFO, 7: sqSocket, 13: sqFIFO, 14: sqSocket}[in.typ]
	default:
		return nil, errSquashFS
	}
	if in.typ == sqFile {
		if in.size < 0 || in.start < 0 {
			return nil, errSquashFS
		}
		// sasquatch counts the blocks in 32 bits, so a size from 1<<44 can give
		// a small file.
		n, rest := in.size/s.blockSize, in.size%s.blockSize
		if in.frag == 0xFFFFFFFF {
			if rest != 0 {
				n++
			}
		} else if rest != 0 && int(in.frag) >= s.fragCount {
			return nil, errSquashFS
		}
		if low := int(int32(n)); low != n {
			n, in.size = low, low*s.blockSize
			if in.frag != 0xFFFFFFFF {
				in.size += rest
			}
		}
		if n < 0 {
			return nil, errSquashFS
		}
		if n > len(s.img) {
			return nil, errSquashFS
		}
		if in.blocks, err = u32(n); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// fragment returns the data of fragment i.
func (s *sqfs) fragment(i uint32) ([]byte, error) {
	if int(i) >= s.fragCount {
		return nil, errSquashFS
	}
	p := s.fragTable + 8*int(i/512)
	if p < 0 || p+8 > len(s.img) {
		return nil, errSquashFS
	}
	m, err := s.meta(int(s.order.Uint64(s.img[p:])), 16*int(i%512))
	if err != nil {
		return nil, err
	}
	e, err := m.read(16)
	if err != nil {
		return nil, err
	}
	return s.block(int(s.order.Uint64(e)), s.order.Uint32(e[8:]))
}

// block reads a block of data at pos whose size field is size: the bit 24
// is set when the block is not compressed.
func (s *sqfs) block(pos int, size uint32) ([]byte, error) {
	n := int(size &^ (1 << 24))
	if n > s.blockSize || pos < 0 || pos+n > len(s.img) {
		return nil, errSquashFS
	}
	b := s.img[pos : pos+n]
	if size&0x1000000 != 0 {
		return b, nil
	}
	if s.bad[pos] {
		return nil, errSquashFS
	}
	b, err := s.decompress(b, s.blockSize)
	if err != nil {
		s.bad[pos] = true
	}
	return b, err
}

// data writes the data of a file to w.
func (s *sqfs) data(in *inode, w func([]byte) bool) error {
	pos, left := in.start, in.size
	for _, b := range in.blocks {
		n := int(b &^ (1 << 24))
		var d []byte
		if n == 0 {
			d = make([]byte, min(s.blockSize, left)) // a sparse block
		} else {
			var err error
			if d, err = s.block(pos, b); err != nil {
				return err
			}
			pos += n
		}
		// A damaged block can be short. sasquatch writes a whole block, whose
		// rest is zero.
		if n := min(s.blockSize, left); len(d) < n {
			d = append(slices.Clone(d), make([]byte, n-len(d))...)
		} else {
			d = d[:n]
		}
		if !w(d) {
			return errSquashFS
		}
		left -= len(d)
	}
	if left > 0 && in.frag != 0xFFFFFFFF {
		f, err := s.fragment(in.frag)
		if err != nil {
			return err
		}
		// The bytes after a short block are zero, as in the blocks above.
		if in.fragOffset < 0 || in.fragOffset+left > max(len(f), s.blockSize) {
			return errSquashFS
		}
		if n := in.fragOffset + left; n > len(f) {
			f = append(slices.Clone(f), make([]byte, n-len(f))...)
		}
		if !w(f[in.fragOffset : in.fragOffset+left]) {
			return errSquashFS
		}
		left = 0
	}
	if left != 0 {
		return errSquashFS
	}
	return nil
}

// entry is one entry of a folder.
type entry struct {
	name string
	ref  uint64
	dir  bool // the entry is a folder
}

// dir reads the entries of a folder. As in sasquatch, a folder is not valid
// when a name holds a slash or a NUL, or when the names are not in order.
func (s *sqfs) dir(in *inode) ([]entry, error) {
	// The size of a folder counts three bytes more than its entries.
	left := in.size - 3
	if left <= 0 {
		return nil, nil
	}
	m, err := s.meta(s.dirTable+in.start, in.offset)
	if err != nil {
		return nil, err
	}
	var out []entry
	for left > 0 {
		h, err := m.read(12)
		if err != nil {
			return nil, err
		}
		left -= 12
		count, start := int(s.order.Uint32(h))+1, int(s.order.Uint32(h[4:]))
		if count > 256 {
			return nil, errSquashFS
		}
		for range count {
			e, err := m.read(8)
			if err != nil {
				return nil, err
			}
			n := int(s.order.Uint16(e[6:])) + 1
			name, err := m.read(n)
			if err != nil {
				return nil, err
			}
			left -= 8 + n
			if bytes.ContainsAny(name, "/\x00") || len(out) > 0 && out[len(out)-1].name >= string(name) {
				return nil, errSquashFS
			}
			ref := uint64(start)<<16 | uint64(s.order.Uint16(e))
			out = append(out, entry{name: string(name), ref: ref, dir: s.order.Uint16(e[4:]) == sqDir})
		}
	}
	return out, nil
}

// extractSquashFS writes the files of the image, as sasquatch writes them
// when a user runs it, under squashfs-root: with no device, FIFO or socket. A
// link that leaves the root is cleaned as binwalk cleans the links of its own
// extractors, so that it stays inside.
func extractSquashFS(data []byte, off int, out *walk.Output) walk.Extraction {
	m, err := parseSquashFS(data, off)
	if err != nil {
		return walk.Extraction{}
	}
	if out == nil {
		return walk.Extraction{OK: true}
	}
	// binwalk runs sasquatch with the byte order of the header. An image
	// before 4.0 has the layout of squashfs3.go.
	if h, ok := squashfsHeader(data[off:]); ok && h.major < 4 {
		return extractSquashFS3(data[off:off+m.Size], h.big, out)
	}
	s, err := newSqfs(data[off : off+m.Size])
	if err != nil {
		return walk.Extraction{}
	}
	root, err := s.inode(s.rootRef)
	if err != nil || root.typ != sqDir {
		return walk.Extraction{}
	}
	entries, err := s.dir(root)
	if err != nil {
		return walk.Extraction{OK: s.skips(err)}
	}
	s.seen[root.number] = true
	if !out.CreateDirectory("squashfs-root") || s.write(out.Sub("squashfs-root"), "", entries, 0) != nil {
		return walk.Extraction{}
	}
	return walk.Extraction{OK: true}
}

// skips reports whether sasquatch skips a file or a folder whose data has the
// error err. With gzip it stops, and with another compressor the timing of its
// threads decides, as skip of squashfs3.go says. A compressor that the program
// did not register is not an error of the data.
func (s *sqfs) skips(err error) bool {
	const gzip = 1
	return s.comp != gzip && !errors.Is(err, errCompression)
}

// write writes the entries of the folder at the path p.
func (s *sqfs) write(out *walk.Output, p string, entries []entry, depth int) error {
	if depth > 256 {
		return errSquashFS
	}
	for _, e := range entries {
		if e.name == "." || e.name == ".." {
			continue
		}
		in, err := s.inode(e.ref)
		if err != nil {
			return err
		}
		name := path.Join(p, e.name)
		// sasquatch skips a folder whose entry has another type. An entry
		// that names a file as a folder is an error of the data.
		if e.dir != (in.typ == sqDir) {
			if !e.dir || s.skips(nil) {
				continue
			}
			return errSquashFS
		}
		if !e.dir {
			if err := s.create(out, name, in); err != nil {
				return err
			}
			continue
		}
		sub, err := s.dir(in)
		if err != nil {
			if s.skips(err) {
				continue
			}
			return err
		}
		// A folder whose number came before is a loop, which sasquatch skips.
		if s.seen[in.number] {
			continue
		}
		s.seen[in.number] = true
		if !out.CreateDirectory(name) {
			return errSquashFS
		}
		if err := s.write(out, name, sub, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// create writes the inode in, which is not a folder, at the path name. Two
// inodes with one number are a hard link, and the second is a copy of the
// first.
func (s *sqfs) create(out *walk.Output, name string, in *inode) error {
	l := s.links[in.number]
	if l == nil {
		l = &link4{in: in, ok: true}
		s.links[in.number] = l
	}
	if !l.ok {
		if s.skips(nil) {
			return nil
		}
		return errSquashFS
	}
	in = l.in
	ok := true
	switch in.typ {
	case sqFile:
		if !out.CreateFile(name, nil) {
			return errSquashFS
		}
		err := s.data(in, func(b []byte) bool {
			ok = len(b) == 0 || out.AppendFile(name, b)
			return ok
		})
		if err != nil {
			if !ok || !s.skips(err) {
				return err
			}
			l.ok = false
			out.RemoveFile(name)
			return nil
		}
		// unsquashfs sets the mode of the file. The walker sets the bit
		// of execution for others, which is the one that it keeps.
		if in.mode&0o001 != 0 {
			ok = out.MakeExecutable(name)
		}
	case sqSymlink:
		ok = out.CreateSymlink(name, in.target)
	case sqChar, sqBlock, sqFIFO, sqSocket:
		// binwalk runs sasquatch as the user, who cannot make a device.
		// sasquatch makes a FIFO, and a socket it skips. The walker
		// cannot make a FIFO, so it writes none of these, and the
		// gate skips the FIFOs of sasquatch.
	}
	if !ok {
		return errSquashFS
	}
	return nil
}
