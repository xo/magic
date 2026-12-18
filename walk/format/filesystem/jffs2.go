//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2024 devttys0 and the contributors of binwalk-ng. Under the MIT license, in LICENSE.
// Copyright (c) 2015 Stefan Viehböck and (c) 2026 the contributors of jeffers. Under the MIT license, in LICENSE.
//
// This file translates src/formats/jffs2.rs of binwalk-ng. binwalk-ng
// extracts JFFS2 with the crate jeffers 0.1.1, and this file also translates
// the parts of jeffers that the extractor calls: src/scan.rs, src/node/,
// src/fs/tree.rs, src/fs/inode.rs, src/compression/, src/crc.rs and the
// limits of src/extract/mod.rs.

package filesystem

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"

	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/internal/binwalk"
	"github.com/xo/magic/walk/internal/lzo"
)

// JFFS2 is the signature "jffs2" of binwalk.
var JFFS2 = &walk.Signature{
	Name: "jffs2",
	// The first node is a folder entry, an inode or a clean marker, in
	// either byte order.
	Magic: [][]byte{
		[]byte("\x19\x85\xe0\x01"), []byte("\x19\x85\xe0\x02"), []byte("\x19\x85\x20\x03"),
		[]byte("\x85\x19\x01\xe0"), []byte("\x85\x19\x02\xe0"), []byte("\x85\x19\x03\x20"),
	},
	Description: "JFFS2 filesystem",
	Parse:       parseJFFS2,
	Extract:     extractJFFS2,
}

// jffs2NodeStruct is the header of every node.
var jffs2NodeStruct = binwalk.Struct{
	{Name: "magic", Type: "u16"},
	{Name: "type", Type: "u16"},
	{Name: "size", Type: "u32"},
	{Name: "crc", Type: "u32"},
}

// jffs2HeaderSize is JFFS2_NODE_STRUCT_SIZE, the bytes of a node header.
const jffs2HeaderSize = 12

// parseJFFS2 is jffs2_parser. It finds the nodes that follow the first one,
// each within 128 KiB of the end of the one before, and needs three of
// them. The size runs to the end of the last node, and stops at the end of
// the data.
func parseJFFS2(data []byte, off int) (walk.Match, error) {
	const (
		maxPageSize  = 0x20000
		minNodeCount = 2
	)
	first, ok := jffs2NodeHeader(data[off:])
	if !ok {
		return walk.Match{}, walk.ErrNoMatch
	}
	eof := off + jffs2Pad(first.size)
	if eof >= len(data) {
		return walk.Match{}, walk.ErrNoMatch
	}
	magic := []byte("\x85\x19")
	if first.big {
		magic = []byte("\x19\x85")
	}
	count := 1
	// binwalk visits every match of the magic after the first node. A
	// match before the end of the last node is inside its data, so the
	// search goes on from that end.
	for p := eof; p < len(data); p++ {
		i := bytes.Index(data[p:], magic)
		if i < 0 {
			break
		}
		start := p + i
		if start < eof {
			p = eof - 1
			continue
		}
		p = start
		if start-eof > maxPageSize {
			break
		}
		hdr, ok := binwalk.Range(data, start, start+jffs2HeaderSize)
		if !ok {
			break
		}
		if h, ok := jffs2NodeHeader(hdr); ok {
			count++
			// binwalk-ng stops the end at the end of the data, so that a
			// node with a wrong size does not hide the nodes after it.
			eof = min(start+jffs2Pad(h.size), len(data))
		}
	}
	if count <= minNodeCount {
		return walk.Match{}, walk.ErrNoMatch
	}
	size := eof - off
	return walk.Match{
		Offset:      off,
		Size:        size,
		Confidence:  walk.High,
		Description: fmt.Sprintf("JFFS2 filesystem, %s, nodes: %d, total size: %d bytes", endianName(first.big), count, size),
	}, nil
}

// jffs2Header is a node header that parse_jffs2_node_header accepts.
type jffs2Header struct {
	size int
	typ  int
	big  bool
}

// jffs2NodeHeader is parse_jffs2_node_header. It reads the header as little
// endian, then as big endian when the magic does not match, and checks the
// CRC of the first eight bytes.
func jffs2NodeHeader(data []byte) (jffs2Header, bool) {
	const magic = 0x1985
	f, ok := jffs2NodeStruct.Parse(data, false)
	if !ok {
		return jffs2Header{}, false
	}
	big := false
	if f["magic"] != magic {
		if f, ok = jffs2NodeStruct.Parse(data, true); !ok {
			return jffs2Header{}, false
		}
		big = true
	}
	if f["magic"] != magic || int(jffs2CRC(data[:8])) != f["crc"] {
		return jffs2Header{}, false
	}
	return jffs2Header{size: f["size"], typ: f["type"], big: big}, true
}

// jffs2CRC is jffs2_node_crc, the CRC-32 of JFFS2: the CRC of zlib with no
// inversion at the start or at the end. It is mtd_crc of jeffers too.
func jffs2CRC(data []byte) uint32 {
	return ^crc32.Update(^uint32(0), crc32.IEEETable, data)
}

// jffs2Pad is roundup: nodes start at a multiple of four bytes.
func jffs2Pad(n int) int {
	return (n + 3) &^ 3
}

// The magics, node types, compressions and modes that jeffers reads.
const (
	jffs2Magic    = 0x1985
	jffs2OldMagic = 0x1984

	jffs2TypeDirent = 0xE001
	jffs2TypeInode  = 0xE002

	jffs2ComprNone       = 0x00
	jffs2ComprZero       = 0x01
	jffs2ComprRtime      = 0x02
	jffs2ComprCopy       = 0x04
	jffs2ComprZlib       = 0x06
	jffs2ComprLZO        = 0x07
	jffs2ComprLZMA       = 0x08
	jffs2ComprLZMANoSize = 0x15

	jffs2DirentSize = 40
	jffs2InodeSize  = 68

	sIFMT   = 0o170000
	sIFSOCK = 0o140000
	sIFLNK  = 0o120000
	sIFREG  = 0o100000
	sIFBLK  = 0o060000
	sIFDIR  = 0o040000
	sIFCHR  = 0o020000
	sIFIFO  = 0o010000
)

// The limits of jeffers: max_file_size and max_extent_size of the default
// ExtractOptions, MAX_SYMLINK_TARGET and MAX_DEVICE_PAYLOAD. The tree has
// at most 256 levels of folders, and the path of an entry outside the tree
// at most 100 parents.
const (
	jffs2MaxFile     = 1 << 30
	jffs2MaxExtent   = 64 << 20
	jffs2MaxSymlink  = 4096
	jffs2MaxDevice   = 4
	jffs2MaxDepth    = 256
	jffs2MaxOrphanUp = 100
)

// jffs2MaxDecoded is a limit of the walker, which jeffers does not have: the
// bytes that one extraction decodes. Each name of an inode decodes its data
// again, so an image with many names for one large file can make much more
// data than it holds.
const jffs2MaxDecoded = 256 << 20

var (
	// errJFFS2 is an extent that jeffers cannot read. Its file is not
	// extracted, and the extraction goes on.
	errJFFS2 = errors.New("jffs2: the data of the inode is not valid")
	// errJFFS2Limit fails the extraction at jffs2MaxDecoded.
	errJFFS2Limit = errors.New("jffs2: the extraction decodes too much data")
)

// extractJFFS2 is extract_jffs2. It parses the match again, scans the image
// that the parser found with jeffers::scan, builds the tree of entries with
// build_tree, and writes each entry. A failed entry does not stop it, and
// it succeeds when it wrote one entry. Without an output, it succeeds when
// the tree has an entry. It reports the size of the image, as binwalk-ng
// does when the scan works.
func extractJFFS2(data []byte, off int, out *walk.Output) walk.Extraction {
	m, err := parseJFFS2(data, off)
	if err != nil {
		return walk.Extraction{}
	}
	img, ok := binwalk.Range(data, off, off+m.Size)
	if !ok {
		return walk.Extraction{}
	}
	ix, ok := jffs2Scan(img, jffs2DetectOrder(img))
	if !ok {
		return walk.Extraction{}
	}
	entries := jffs2BuildTree(ix)
	r := walk.Extraction{Size: len(img), HasSize: true}
	if len(entries) == 0 {
		return r
	}
	if out == nil {
		r.OK = true
		return r
	}
	x := &jffs2Extractor{ix: ix, out: out}
	for _, e := range entries {
		p, ok := jffs2EntryPath(e.path)
		if !ok {
			continue
		}
		done, err := x.entry(e, p)
		if err != nil {
			return walk.Extraction{}
		}
		r.OK = r.OK || done
	}
	// The modes of the folders come last, the deepest first, so that a mode
	// without write permission does not stop a write inside the folder.
	slices.SortStableFunc(x.folders, func(a, b jffs2Folder) int {
		return cmp.Compare(strings.Count(b.path, "/"), strings.Count(a.path, "/"))
	})
	for _, f := range x.folders {
		out.SetOwnership(f.path, f.uid, f.gid)
		out.SetMode(f.path, f.mode)
	}
	return r
}

// jffs2Order is a byte order that reads and appends.
type jffs2Order interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

// jffs2Head is NodeHeader of jeffers, read in one byte order.
type jffs2Head struct {
	typ    uint16
	totlen uint32
	crcOK  bool
}

// jffs2ReadHead is NodeHeader::parse. b holds at least 12 bytes, and starts
// with a magic.
func jffs2ReadHead(b []byte, o jffs2Order) jffs2Head {
	return jffs2Head{
		typ:    o.Uint16(b[2:]),
		totlen: o.Uint32(b[4:]),
		crcOK:  jffs2CRC(b[:8]) == o.Uint32(b[8:]),
	}
}

// jffs2Finder is MagicFinders of jeffers. It keeps the next match of the
// magic and of the old magic, so that it searches for a magic that the image
// does not hold only once.
type jffs2Finder struct {
	img   []byte
	magic [2][]byte
	next  [2]int // -2 before the first search, -1 when no match is left
}

func newJFFS2Finder(img []byte, o jffs2Order) *jffs2Finder {
	return &jffs2Finder{
		img:   img,
		magic: [2][]byte{o.AppendUint16(nil, jffs2Magic), o.AppendUint16(nil, jffs2OldMagic)},
		next:  [2]int{-2, -2},
	}
}

// at is next_offset: the first match of either magic at pos or after it,
// or -1. pos is at most the length of the image, and does not go down.
func (f *jffs2Finder) at(pos int) int {
	best := -1
	for i, m := range f.magic {
		if f.next[i] == -2 || (f.next[i] >= 0 && f.next[i] < pos) {
			f.next[i] = -1
			if j := bytes.Index(f.img[pos:], m); j >= 0 {
				f.next[i] = pos + j
			}
		}
		if n := f.next[i]; n >= 0 && (best < 0 || n < best) {
			best = n
		}
	}
	return best
}

// jffs2DetectOrder is detect_endian. A magic at the start of the image with
// a valid header gives the byte order, little endian first. Otherwise the
// order with more valid headers in the first MiB wins, and little endian
// wins a tie.
func jffs2DetectOrder(img []byte) jffs2Order {
	if len(img) >= 2 {
		for _, o := range []jffs2Order{binary.LittleEndian, binary.BigEndian} {
			if v := o.Uint16(img); (v == jffs2Magic || v == jffs2OldMagic) && jffs2FirstValid(img, o) {
				return o
			}
		}
	}
	probe := img[:min(len(img), 1<<20)]
	if jffs2CountValid(probe, binary.BigEndian) > jffs2CountValid(probe, binary.LittleEndian) {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// jffs2FirstValid is first_header_valid: the header at the start of the
// image has a valid CRC, and its node fits in the image.
func jffs2FirstValid(img []byte, o jffs2Order) bool {
	if len(img) < jffs2HeaderSize {
		return false
	}
	h := jffs2ReadHead(img, o)
	return h.crcOK && h.totlen >= jffs2HeaderSize && uint64(h.totlen) <= uint64(len(img))
}

// jffs2CountValid is count_valid_headers: the valid headers that the scan
// finds, up to 128.
func jffs2CountValid(img []byte, o jffs2Order) int {
	f := newJFFS2Finder(img, o)
	count, pos := 0, 0
	for pos < len(img) && count < 128 {
		off := f.at(pos)
		if off < 0 || off+jffs2HeaderSize > len(img) {
			break
		}
		h := jffs2ReadHead(img[off:], o)
		if h.crcOK && h.totlen >= jffs2HeaderSize {
			count++
			pos = off + jffs2Pad(int(h.totlen))
		} else {
			pos = off + 1
		}
	}
	return count
}

// jffs2Dirent is Dirent of jeffers: a folder entry.
type jffs2Dirent struct {
	pino, version, ino uint32
	name               []byte
	off                int // the offset of the node in the image
}

// jffs2Inode is Inode of jeffers: an inode node, with its compressed data.
type jffs2Inode struct {
	ino, version, mode   uint32
	uid, gid             uint16
	isize, offset, dsize uint32
	compr                byte
	payload              []byte
	off                  int // the offset of the node in the image
}

// jffs2Index is NodeIndex of jeffers: the folder entries in the order of
// the image, and the inode nodes of each inode number, by version and then
// by offset.
type jffs2Index struct {
	order   jffs2Order
	dirents []*jffs2Dirent
	inodes  map[uint32][]*jffs2Inode
}

// latest is latest_inode: the newest node of ino, or nil.
func (ix *jffs2Index) latest(ino uint32) *jffs2Inode {
	nodes := ix.inodes[ino]
	if len(nodes) == 0 {
		return nil
	}
	return nodes[len(nodes)-1]
}

// jffs2Scan is scan_with_options with the default policy of CRCs, Lenient.
// A header whose CRC does not match, whose length is below 12 bytes, or
// whose node passes the end of the image is skipped, and the search goes on
// at the next byte. A CRC of a node, of a name or of data that does not
// match is only a warning in jeffers. A folder entry or an inode too short
// for its fields is skipped. It reports false when it finds no node.
func jffs2Scan(img []byte, o jffs2Order) (*jffs2Index, bool) {
	ix := &jffs2Index{order: o, inodes: map[uint32][]*jffs2Inode{}}
	f := newJFFS2Finder(img, o)
	nodes := 0
	for pos := 0; pos < len(img); {
		off := f.at(pos)
		if off < 0 || off+jffs2HeaderSize > len(img) {
			break
		}
		h := jffs2ReadHead(img[off:], o)
		if !h.crcOK || h.totlen < jffs2HeaderSize || uint64(h.totlen) > uint64(len(img)-off) {
			pos = off + 1
			continue
		}
		node := img[off : off+int(h.totlen)]
		switch h.typ {
		case jffs2TypeDirent:
			if d, ok := jffs2ReadDirent(node, o); ok {
				d.off = off
				ix.dirents = append(ix.dirents, d)
				nodes++
			}
		case jffs2TypeInode:
			if in, ok := jffs2ReadInode(node, o); ok {
				in.off = off
				ix.inodes[in.ino] = append(ix.inodes[in.ino], in)
				nodes++
			}
		default:
			// A clean marker, padding, a summary, an extended attribute, a
			// reference to one, or an unknown type counts as a node.
			nodes++
		}
		pos = off + jffs2Pad(int(h.totlen))
	}
	for _, list := range ix.inodes {
		slices.SortFunc(list, func(a, b *jffs2Inode) int {
			return cmp.Or(cmp.Compare(a.version, b.version), cmp.Compare(a.off, b.off))
		})
	}
	return ix, nodes > 0
}

// jffs2ReadDirent is Dirent::parse. The name must end inside the node.
func jffs2ReadDirent(node []byte, o jffs2Order) (*jffs2Dirent, bool) {
	if len(node) < jffs2DirentSize {
		return nil, false
	}
	end := jffs2DirentSize + int(node[28])
	if end > len(node) {
		return nil, false
	}
	return &jffs2Dirent{
		pino:    o.Uint32(node[12:]),
		version: o.Uint32(node[16:]),
		ino:     o.Uint32(node[20:]),
		name:    node[jffs2DirentSize:end],
	}, true
}

// jffs2ReadInode is Inode::parse. The compressed data must end inside the
// node.
func jffs2ReadInode(node []byte, o jffs2Order) (*jffs2Inode, bool) {
	if len(node) < jffs2InodeSize {
		return nil, false
	}
	csize := uint64(o.Uint32(node[48:]))
	if jffs2InodeSize+csize > uint64(len(node)) {
		return nil, false
	}
	return &jffs2Inode{
		ino:     o.Uint32(node[12:]),
		version: o.Uint32(node[16:]),
		mode:    o.Uint32(node[20:]),
		uid:     o.Uint16(node[24:]),
		gid:     o.Uint16(node[26:]),
		isize:   o.Uint32(node[28:]),
		offset:  o.Uint32(node[44:]),
		dsize:   o.Uint32(node[52:]),
		compr:   node[56],
		payload: node[jffs2InodeSize : jffs2InodeSize+int(csize)],
	}, true
}

// jffs2Entry is Entry of jeffers: the names of the path of an entry, its
// inode, and the type of its newest inode node.
type jffs2Entry struct {
	path [][]byte
	ino  uint32
	kind uint32
}

// jffs2Frame is a folder that the walk of jffs2BuildTree is in.
type jffs2Frame struct {
	dirents []*jffs2Dirent
	next    int
	dir     uint32
	hasDir  bool
	depth   int
}

// jffs2BuildTree is build_tree. For each name in a folder, the entry of the
// highest version wins, and the first one in the image wins a tie. An entry
// of inode 0 deletes the name. Every name of an inode is kept, so a hard
// link is a second file. The walk starts at inode 1, goes through the names
// of each folder in the order of their bytes, and lists a folder before what
// it holds. It goes into each folder once, and into at most 256 levels.
//
// An entry whose folder the walk does not reach comes after the others, in
// the order of the image, with the longest path of known parents. An entry
// whose inode has no node is skipped.
func jffs2BuildTree(ix *jffs2Index) []jffs2Entry {
	type key struct {
		pino uint32
		name string
	}
	resolved := map[key]*jffs2Dirent{}
	for _, d := range ix.dirents {
		k := key{d.pino, string(d.name)}
		if e, ok := resolved[k]; !ok || d.version > e.version {
			resolved[k] = d
		}
	}
	var live []*jffs2Dirent
	for _, d := range resolved {
		if d.ino != 0 {
			live = append(live, d)
		}
	}
	slices.SortFunc(live, func(a, b *jffs2Dirent) int { return cmp.Compare(a.off, b.off) })
	// The parent of an entry outside the tree is any name of its folder:
	// jeffers takes the last one in the image.
	byIno := map[uint32]*jffs2Dirent{}
	children := map[uint32][]*jffs2Dirent{}
	for _, d := range live {
		byIno[d.ino] = d
		children[d.pino] = append(children[d.pino], d)
	}
	for _, list := range children {
		slices.SortFunc(list, func(a, b *jffs2Dirent) int { return bytes.Compare(a.name, b.name) })
	}

	var entries []jffs2Entry
	ancestors := map[uint32]bool{}
	visited := map[uint32]bool{1: true}
	var path [][]byte
	stack := []*jffs2Frame{{dirents: children[1]}}
	for len(stack) > 0 {
		fr := stack[len(stack)-1]
		if fr.next >= len(fr.dirents) {
			stack = stack[:len(stack)-1]
			if fr.hasDir {
				delete(ancestors, fr.dir)
				path = path[:len(path)-1]
			}
			continue
		}
		d := fr.dirents[fr.next]
		fr.next++
		in := ix.latest(d.ino)
		if in == nil {
			continue
		}
		kind := in.mode & sIFMT
		entries = append(entries, jffs2Entry{path: append(slices.Clip(path), d.name), ino: d.ino, kind: kind})
		if kind != sIFDIR || ancestors[d.ino] {
			// Not a folder, or a folder that holds itself.
			continue
		}
		ancestors[d.ino] = true
		switch {
		case visited[d.ino]:
			// A folder with a second name. jeffers goes into it once.
			delete(ancestors, d.ino)
		case fr.depth+1 > jffs2MaxDepth:
			// The entries in it are entries outside the tree.
			delete(ancestors, d.ino)
		default:
			visited[d.ino] = true
			path = append(path, d.name)
			stack = append(stack, &jffs2Frame{dirents: children[d.ino], dir: d.ino, hasDir: true, depth: fr.depth + 1})
		}
	}

	seen := map[string]bool{}
	for _, e := range entries {
		seen[jffs2PathKey(e.path)] = true
	}
	for _, d := range live {
		if visited[d.pino] {
			continue
		}
		in := ix.latest(d.ino)
		if in == nil {
			continue
		}
		p := jffs2OrphanPath(d, byIno)
		if k := jffs2PathKey(p); !seen[k] {
			seen[k] = true
			entries = append(entries, jffs2Entry{path: p, ino: d.ino, kind: in.mode & sIFMT})
		}
	}
	return entries
}

// jffs2OrphanPath is orphan_path: the name of d after the names of its
// parents, up to 100 of them, until a parent has no name or comes back.
func jffs2OrphanPath(d *jffs2Dirent, byIno map[uint32]*jffs2Dirent) [][]byte {
	names := [][]byte{d.name}
	pino := d.pino
	seen := map[uint32]bool{d.ino: true}
	for range jffs2MaxOrphanUp {
		if seen[pino] {
			break
		}
		seen[pino] = true
		p, ok := byIno[pino]
		if !ok {
			break
		}
		names = append(names, p.name)
		pino = p.pino
	}
	slices.Reverse(names)
	return names
}

// jffs2PathKey is a key of a path that keeps the names apart, because a
// name can hold any byte.
func jffs2PathKey(path [][]byte) string {
	var b []byte
	for _, n := range path {
		b = binary.AppendUvarint(b, uint64(len(n)))
		b = append(b, n...)
	}
	return string(b)
}

// jffs2EntryPath is entry_path: the names joined with slashes. It reports
// false when a name is empty, ".", "..", or holds a slash or a NUL, and
// binwalk-ng skips the entry.
func jffs2EntryPath(names [][]byte) (string, bool) {
	parts := make([]string, 0, len(names))
	for _, n := range names {
		s := string(n)
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\x00") {
			return "", false
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "/"), true
}

// jffs2Folder is a folder whose mode extractJFFS2 sets at the end.
type jffs2Folder struct {
	path     string
	mode     uint32
	uid, gid uint32
}

// jffs2Extractor writes the entries of one image.
type jffs2Extractor struct {
	ix      *jffs2Index
	out     *walk.Output
	folders []jffs2Folder
	decoded int
	lzma    lzmaDec
}

// entry is extract_entry. It reports whether it wrote the entry, and fails
// only at the limit of the walker. The newest inode node gives the owner and
// the mode. A link gets no mode, and a folder gets its mode at the end.
// Devices, FIFOs and sockets are files that name them.
func (x *jffs2Extractor) entry(e jffs2Entry, p string) (bool, error) {
	nodes := x.ix.inodes[e.ino]
	latest := nodes[len(nodes)-1]
	var ok bool
	var err error
	switch e.kind {
	case sIFDIR:
		if ok = x.out.CreateDirectory(p); ok {
			x.folders = append(x.folders, jffs2Folder{p, latest.mode & 0o7777, uint32(latest.uid), uint32(latest.gid)})
		}
	case sIFREG:
		ok, err = x.file(nodes, latest, p)
	case sIFLNK:
		if x.parent(p) {
			ok, err = x.symlink(nodes, latest, p)
		}
	case sIFCHR, sIFBLK:
		if x.parent(p) {
			ok, err = x.device(nodes, e.kind, p)
		}
	case sIFIFO:
		ok = x.parent(p) && x.out.CreateFIFO(p)
	case sIFSOCK:
		ok = x.parent(p) && x.out.CreateSocket(p)
	}
	if err != nil {
		return false, err
	}
	if ok {
		x.out.SetOwnership(p, uint32(latest.uid), uint32(latest.gid))
		if e.kind != sIFDIR && e.kind != sIFLNK {
			x.out.SetMode(p, latest.mode&0o7777)
		}
	}
	return ok, nil
}

// parent is ensure_parent: it makes the folder of p.
func (x *jffs2Extractor) parent(p string) bool {
	i := strings.LastIndexByte(p, '/')
	return i < 0 || x.out.CreateDirectory(p[:i])
}

// file is extract_regular_file and write_inode_to_file. The file has the
// size of the newest inode node, isize, up to 1 GiB, and each extent that
// counts is written at its offset, the oldest first. What no extent writes
// is a hole. When an extent cannot be read, the file is removed.
func (x *jffs2Extractor) file(nodes []*jffs2Inode, latest *jffs2Inode, p string) (bool, error) {
	if !x.parent(p) || !x.out.CreateFile(p, nil) {
		return false, nil
	}
	ok, err := x.writeFile(nodes, uint64(latest.isize), p)
	if !ok {
		x.out.RemoveFile(p)
	}
	return ok, err
}

func (x *jffs2Extractor) writeFile(nodes []*jffs2Inode, size uint64, p string) (bool, error) {
	if size > jffs2MaxFile || !x.out.TruncateFile(p, int64(size)) {
		return false, nil
	}
	for _, l := range jffs2LiveExtents(nodes, size) {
		b, err := x.extent(l.node, l.needed)
		if err != nil {
			return false, jffs2LimitOnly(err)
		}
		if !x.out.WriteFileAt(p, b[:min(l.needed, len(b))], int64(l.start)) {
			return false, nil
		}
	}
	return true, nil
}

// symlink is extract_symlink. The target is the data of the inode, of at
// most 4096 bytes, with no NUL.
func (x *jffs2Extractor) symlink(nodes []*jffs2Inode, latest *jffs2Inode, p string) (bool, error) {
	size := jffs2SpecialSize(nodes, latest, true)
	if size > jffs2MaxSymlink {
		return false, nil
	}
	b, err := x.read(nodes, size)
	if err != nil || bytes.IndexByte(b, 0) >= 0 {
		return false, jffs2LimitOnly(err)
	}
	return x.out.CreateSymlink(p, string(b)), nil
}

// device is extract_device and decode_device: the numbers of the device in
// the byte order of the image, in the old form of 2 bytes or the new form
// of 4.
func (x *jffs2Extractor) device(nodes []*jffs2Inode, kind uint32, p string) (bool, error) {
	size := jffs2SpecialSize(nodes, nodes[len(nodes)-1], false)
	if size > jffs2MaxDevice {
		return false, nil
	}
	b, err := x.read(nodes, size)
	if err != nil {
		return false, jffs2LimitOnly(err)
	}
	var major, minor uint32
	switch len(b) {
	case 2:
		id := x.ix.order.Uint16(b)
		major, minor = uint32(id>>8), uint32(id&0xFF)
	case 4:
		id := x.ix.order.Uint32(b)
		major, minor = (id&0xFFF00)>>8, (id&0xFF)|((id>>12)&0xFFF00)
	default:
		return false, nil
	}
	if kind == sIFBLK {
		return x.out.CreateBlockDevice(p, int(major), int(minor)), nil
	}
	return x.out.CreateCharDevice(p, int(major), int(minor)), nil
}

// jffs2LimitOnly returns err when it is the limit of the walker, and nil
// for an extent that cannot be read.
func jffs2LimitOnly(err error) error {
	if errors.Is(err, errJFFS2Limit) {
		return err
	}
	return nil
}

// jffs2SpecialSize is special_payload_size: the size of the data of a link
// or a device. A link takes isize of the newest node when it is not 0.
// Otherwise the size is dsize of the newest node that has data.
func jffs2SpecialSize(nodes []*jffs2Inode, latest *jffs2Inode, preferIsize bool) uint64 {
	if preferIsize && latest.isize != 0 {
		return uint64(latest.isize)
	}
	for _, n := range slices.Backward(nodes) {
		if n.dsize > 0 {
			return uint64(n.dsize)
		}
	}
	return 0
}

// read is read_inode_data: size bytes, zeros where no extent writes.
func (x *jffs2Extractor) read(nodes []*jffs2Inode, size uint64) ([]byte, error) {
	out := make([]byte, size)
	for _, l := range jffs2LiveExtents(nodes, size) {
		b, err := x.extent(l.node, l.needed)
		if err != nil {
			return nil, err
		}
		copy(out[l.start:], b[:min(l.needed, len(b))])
	}
	return out, nil
}

// jffs2Live is an extent that live_extents gives: a node, the offset of its
// data in the file, and the bytes of it that the file keeps.
type jffs2Live struct {
	node   *jffs2Inode
	start  uint64
	needed int
}

// jffs2LiveExtents is live_extents: the nodes with data that starts before
// size and that newer nodes do not cover, oldest first.
func jffs2LiveExtents(nodes []*jffs2Inode, size uint64) []jffs2Live {
	stale := jffs2Stale(nodes, size)
	var live []jffs2Live
	for i, n := range nodes {
		start := uint64(n.offset)
		if n.dsize == 0 || stale[i] || start >= size {
			continue
		}
		live = append(live, jffs2Live{node: n, start: start, needed: int(min(size-start, uint64(n.dsize)))})
	}
	return live
}

// jffs2Span is a run of bytes of a file that newer nodes write.
type jffs2Span struct{ start, end uint64 }

// jffs2Stale is stale_extents: from the newest node, a node is stale when
// the nodes after it already write each of its bytes below size. jeffers
// does not decode a stale node, so its data can be damaged.
func jffs2Stale(nodes []*jffs2Inode, size uint64) []bool {
	stale := make([]bool, len(nodes))
	// covered holds runs in order, which neither overlap nor touch.
	var covered []jffs2Span
	for i, n := range slices.Backward(nodes) {
		if n.dsize == 0 {
			continue
		}
		start := uint64(n.offset)
		end := min(start+uint64(n.dsize), size)
		if start >= end {
			stale[i] = true
			continue
		}
		// j is the first run that starts after start.
		j, _ := slices.BinarySearchFunc(covered, start, func(s jffs2Span, v uint64) int {
			if s.start > v {
				return 1
			}
			return -1
		})
		if j > 0 && covered[j-1].end >= end {
			stale[i] = true
			continue
		}
		// insert_interval: join the run before when it reaches start, and
		// each run after that starts at the new end or before it.
		lo := j
		if lo > 0 && covered[lo-1].end >= start {
			lo--
			start = covered[lo].start
			end = max(end, covered[lo].end)
		}
		hi := j
		for hi < len(covered) && covered[hi].start <= end {
			end = max(end, covered[hi].end)
			hi++
		}
		covered = slices.Replace(covered, lo, hi, jffs2Span{start, end})
	}
	return stale
}

// extent is node_data: the data of n, of at most 64 MiB, decoded to exactly
// dsize bytes. A node of zeros gives only the needed bytes. jeffers checks
// the CRC of the data only for a warning.
func (x *jffs2Extractor) extent(n *jffs2Inode, needed int) ([]byte, error) {
	if n.dsize > jffs2MaxExtent {
		return nil, errJFFS2
	}
	dsize := int(n.dsize)
	switch n.compr {
	case jffs2ComprNone, jffs2ComprCopy:
		if len(n.payload) != dsize {
			return nil, errJFFS2
		}
		return n.payload, nil
	case jffs2ComprZero:
		dsize = min(needed, dsize)
	}
	if x.decoded += dsize; x.decoded > jffs2MaxDecoded {
		return nil, errJFFS2Limit
	}
	var out []byte
	var err error
	switch n.compr {
	case jffs2ComprZero:
		return make([]byte, dsize), nil
	case jffs2ComprZlib:
		out, err = jffs2Zlib(n.payload, dsize)
	case jffs2ComprRtime:
		out, err = jffs2Rtime(n.payload, dsize)
	case jffs2ComprLZO:
		out, err = lzo.DecodeStrict(n.payload, dsize)
	case jffs2ComprLZMA:
		// The stream has no header: lc, lp and pb are 0, and the dictionary
		// has 8 KiB.
		x.lzma.reset(lzmaRS, 0, 0, 0, 0x2000, n.payload)
		err = x.lzma.decode(dsize)
		out = x.lzma.out
	case jffs2ComprLZMANoSize:
		// The stream starts with its properties and its dictionary.
		if len(n.payload) < 5 || n.payload[0] >= 9*5*5 {
			return nil, errJFFS2
		}
		lc, lp, pb := lzmaProps(n.payload[0])
		x.lzma.reset(lzmaRS, lc, lp, pb, max(binary.LittleEndian.Uint32(n.payload[1:]), 0x1000), n.payload[5:])
		err = x.lzma.decode(dsize)
		out = x.lzma.out
	default:
		// rubin, dynrubin and the unknown compressions.
		return nil, errJFFS2
	}
	if err != nil || len(out) != dsize {
		return nil, errJFFS2
	}
	return out, nil
}

// jffs2Zlib is zlib_into of jeffers: one zlib stream, with its Adler-32,
// that gives exactly dsize bytes. The bytes after it do not count.
func jffs2Zlib(src []byte, dsize int) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(src))
	if err != nil {
		return nil, fmt.Errorf("jffs2: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(dsize)+1))
	if err != nil {
		return nil, fmt.Errorf("jffs2: %w", err)
	}
	return out, nil
}

// jffs2Rtime is rtime::decompress_into of jeffers. Each pair of bytes is a
// byte and the length of a copy from after the last place of that byte. A
// copy that passes destlen fails.
func jffs2Rtime(in []byte, destlen int) ([]byte, error) {
	var positions [256]int
	out := make([]byte, destlen)
	outpos, pos := 0, 0
	for outpos < destlen {
		if pos+2 > len(in) {
			return nil, errJFFS2
		}
		value, repeat := in[pos], int(in[pos+1])
		pos += 2
		out[outpos] = value
		outpos++
		backoffs := positions[value]
		positions[value] = outpos
		if repeat > destlen-outpos {
			return nil, errJFFS2
		}
		for range repeat {
			out[outpos] = out[backoffs]
			outpos++
			backoffs++
		}
	}
	return out, nil
}
