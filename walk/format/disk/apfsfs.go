//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package disk

import (
	"encoding/binary"
	"errors"
	"strings"
)

// This file reads the Apple File System, as the Apple File System Reference
// of Apple describes it. All numbers are little-endian. apfssz.go writes the
// files that 7z writes, and apfscmp.go reads the files that are compressed.

// errAPFS is the error of a file system that is not valid.
var errAPFS = errors.New("disk: the APFS data is not valid")

// The offsets and the constants of the format, with the names of the
// reference.
const (
	apfsBlock = 4096 // the smallest block, and the block that every image has

	objOID  = 8 // obj_phys
	objType = 24
	objSub  = 28
	objSize = 32

	typeSuper  = 1 // the types and the subtypes of objects
	typeRoot   = 2
	typeNode   = 3
	typeMap    = 11
	typeVolume = 13
	subMap     = 11
	subFiles   = 14

	nxBlockSize  = 36 // nx_superblock
	nxBlockCount = 40
	nxOmapOID    = 160
	nxMax        = 180
	nxFSOID      = 184
	nxMaxFS      = 100

	omapTreeOID = 48 // omap_phys

	btnFlags  = 32 // btree_node_phys
	btnLevel  = 34
	btnKeys   = 36
	btnTable  = 40
	btnData   = 56
	btnInfo   = 40 // the size of btree_info, at the end of a root
	btnRoot   = 1
	btnLeaf   = 2
	btnFixed  = 4
	btnHashed = 8
	btnBare   = 16 // a node that has no header

	treePhysical = 0x10  // a flag of btree_info: the nodes are named by their blocks
	treeKind     = 0x110 // and the flag of a tree whose nodes have no header

	fsIncompat  = 56 // apfs_superblock
	fsOmapOID   = 128
	fsTreeOID   = 136
	fsName      = 704
	fsHashedKey = 1 | 8 // names that are not case-sensitive or not normalized

	recInode  = 3 // j_obj_types
	recXattr  = 4
	recExtent = 8
	recDir    = 9

	inoRoot       = 2
	inoPrivate    = 3
	inoCompressed = 0x20    // UF_COMPRESSED in bsd_flags
	inoHasSize    = 0x40000 // INODE_HAS_UNCOMPRESSED_SIZE in internal_flags
	xfName        = 4
	xfDstream     = 8
	xattrStream   = 1
	xattrEmbedded = 2

	modeType    = 0o170000
	modeDir     = 0o040000
	modeRegular = 0o100000
	modeLink    = 0o120000
)

// apfs is an image of an APFS container.
type apfs struct {
	b     []byte
	size  int // the size of a block
	nodes int // the nodes that the reader can still read
	forks int // the bytes of resource forks that it can still read
}

// apfsExtent is a run of the content of a file.
type apfsExtent struct {
	size  uint64
	block uint64 // the first block, which is 0 for a hole
}

// apfsStream is the content of a file.
type apfsStream struct {
	runs   []apfsExtent
	size   uint64
	broken bool // a run does not start where the run before it ends
}

// apfsAttr is an extended attribute. It has its data, or the stream that has
// it.
type apfsAttr struct {
	name   string
	data   []byte
	stream uint64
	size   uint64
	inline bool
}

// apfsInode is a file, a folder, a link or another node of a volume.
type apfsInode struct {
	id     uint64
	name   string
	stream uint64 // the object that has the extents
	size   uint64
	real   uint64 // the size of the content of a compressed file
	mode   uint16
	flags  uint32 // bsd_flags
	plain  bool   // the inode has the size of a stream
	attrs  []apfsAttr
}

// apfsEntry is a name in a folder.
type apfsEntry struct {
	parent, id uint64
	name       string
	kind       uint16 // the type bits of the mode of the inode
}

// apfsVolume is a volume, with every record that the walker needs.
type apfsVolume struct {
	name    string
	inodes  map[uint64]*apfsInode
	order   []*apfsInode
	entries []apfsEntry
	extents map[uint64]*apfsStream
	last    uint64 // the inode of the last record
}

// block returns the block n, or nil when the image does not hold it.
func (a *apfs) block(n uint64) []byte {
	if n >= uint64(len(a.b)/a.size) {
		return nil
	}
	return a.b[int(n)*a.size:][:a.size]
}

// object returns the block n when it holds an object of the type, and its
// checksum is right.
func (a *apfs) object(n uint64, typ uint16) ([]byte, bool) {
	b := a.block(n)
	return b, b != nil && binary.LittleEndian.Uint16(b[objType:]) == typ && apfsSum(b)
}

// apfsSum reports whether the checksum of an object is right, the checksum of
// Fletcher with 64 bits.
func apfsSum(b []byte) bool {
	const m = 1<<32 - 1
	var s1, s2 uint64
	for i := 8; i+4 <= len(b); i += 4 {
		s1 = (s1 + uint64(binary.LittleEndian.Uint32(b[i:]))) % m
		s2 = (s2 + s1) % m
	}
	c1 := m - (s1+s2)%m
	c2 := m - (s1+c1)%m
	return binary.LittleEndian.Uint64(b) == c2<<32|c1
}

// openAPFS reads the superblock of the container in the first block. A
// checkpoint can have a newer one, but 7z does not look for it.
func openAPFS(b []byte) (*apfs, []byte, error) {
	if len(b) < apfsBlock {
		return nil, nil, errAPFS
	}
	size, count := uint64(binary.LittleEndian.Uint32(b[nxBlockSize:])), binary.LittleEndian.Uint64(b[nxBlockCount:])
	if size < apfsBlock || size > 1<<16 || size&(size-1) != 0 {
		return nil, nil, errAPFS
	}
	if have := uint64(len(b)) / size; count < have {
		b = b[:count*size]
	}
	a := &apfs{b: b, size: int(size)}
	a.nodes, a.forks = len(b)/a.size*4, len(b)*4
	sb, ok := a.object(0, typeSuper)
	if !ok || binary.LittleEndian.Uint64(sb[objOID:]) != 1 || binary.LittleEndian.Uint32(sb[objSub:]) != 0 || string(sb[objSize:objSize+4]) != "NXSB" || binary.LittleEndian.Uint32(sb[nxMax:]) > nxMaxFS {
		return nil, nil, errAPFS
	}
	return a, sb, nil
}

// apfsVisit gets each record of a leaf. It stops the walk when it is false.
type apfsVisit func(key, val []byte) bool

// apfsTree is a tree of records.
type apfsTree struct {
	sub     uint32                      // the subtype of the nodes
	flags   uint32                      // the flags of treeKind that the tree has
	resolve func(uint64) (uint64, bool) // the block of a node
	visit   apfsVisit                   // gets the records of the leaves

	nodes, keys uint64 // what the walk found
}

// walk visits the records of the tree whose root is the object oid, in their
// order. The root has the count of the nodes and of the keys.
func (a *apfs) walk(t *apfsTree, oid uint64) error {
	root, err := a.node(t, oid, -1)
	if err != nil {
		return err
	}
	info := root[len(root)-btnInfo:]
	if t.flags == treePhysical && (binary.LittleEndian.Uint32(info[8:]) != 16 || binary.LittleEndian.Uint32(info[12:]) != 16) {
		return errAPFS
	}
	if binary.LittleEndian.Uint32(info)&treeKind != t.flags || binary.LittleEndian.Uint32(info[8:]) >= uint32(a.size) ||
		binary.LittleEndian.Uint64(info[24:]) != t.keys || binary.LittleEndian.Uint64(info[32:]) != t.nodes {
		return errAPFS
	}
	return nil
}

// node visits the records under the node oid, which has the level, or is the
// root when level is negative. It returns the block of the node.
func (a *apfs) node(t *apfsTree, oid uint64, level int) ([]byte, error) {
	if a.nodes--; a.nodes < 0 {
		return nil, errAPFS
	}
	typ := uint16(typeNode)
	if level < 0 {
		typ = typeRoot
	}
	n, ok := t.resolve(oid)
	if !ok {
		return nil, errAPFS
	}
	b, ok := a.object(n, typ)
	if !ok || binary.LittleEndian.Uint32(b[objSub:]) != t.sub {
		return nil, errAPFS
	}
	l := int(binary.LittleEndian.Uint16(b[btnLevel:]))
	flags := binary.LittleEndian.Uint16(b[btnFlags:]) & (btnRoot | btnLeaf | btnFixed | btnBare)
	want := uint16(0)
	if level < 0 {
		want |= btnRoot
	}
	if l == 0 {
		want |= btnLeaf
	}
	if t.flags == treePhysical {
		want |= btnFixed
	}
	if flags != want {
		return nil, errAPFS
	}
	t.nodes++
	return b, a.records(b, func(key, val []byte) error {
		if l > 0 {
			if len(val) != 8 {
				return errAPFS
			}
			_, err := a.node(t, binary.LittleEndian.Uint64(val), l-1)
			return err
		}
		if t.keys++; !t.visit(key, val) {
			return errAPFS
		}
		return nil
	})
}

// records gives each key and value of the node b to f.
func (a *apfs) records(b []byte, f func(key, val []byte) error) error {
	flags := binary.LittleEndian.Uint16(b[btnFlags:])
	count := int(binary.LittleEndian.Uint32(b[btnKeys:]))
	table := btnData + int(binary.LittleEndian.Uint16(b[btnTable:]))
	end := len(b)
	if flags&btnRoot != 0 {
		end -= btnInfo
	}
	keys := table + int(binary.LittleEndian.Uint16(b[btnTable+2:]))
	size := 8
	if flags&btnFixed != 0 {
		size = 4
	}
	if keys > end || count > (keys-table)/size {
		return errAPFS
	}
	for i := range count {
		e := b[table+i*size:]
		k := keys + int(binary.LittleEndian.Uint16(e))
		var v, kn, vn int
		if size == 4 {
			// The keys and values of the trees of object maps have one size.
			v, kn, vn = int(binary.LittleEndian.Uint16(e[2:])), 16, 16
			if flags&btnLeaf == 0 {
				vn = 8
			}
		} else {
			kn = int(binary.LittleEndian.Uint16(e[2:]))
			v, vn = int(binary.LittleEndian.Uint16(e[4:])), int(binary.LittleEndian.Uint16(e[6:]))
		}
		if v > end || vn > v || k+kn > end {
			return errAPFS
		}
		v = end - v
		if err := f(b[k:k+kn], b[v:v+vn]); err != nil {
			return err
		}
	}
	return nil
}

// apfsMap is the content of an object map: the block of each object.
type apfsMap map[uint64]uint64

// physical is the block of an object whose number is its block.
func physical(oid uint64) (uint64, bool) { return oid, true }

// objectMap reads the object map at the block n.
func (a *apfs) objectMap(n uint64) (apfsMap, error) {
	b, ok := a.object(n, typeMap)
	if !ok || binary.LittleEndian.Uint64(b[objOID:]) != n {
		return nil, errAPFS
	}
	m, last, stop := apfsMap{}, uint64(0), false
	err := a.walk(&apfsTree{sub: subMap, flags: treePhysical, resolve: physical, visit: func(k, v []byte) bool {
		if len(k) != 16 || len(v) != 16 || binary.LittleEndian.Uint32(v[4:]) != uint32(a.size) {
			return false
		}
		// 7z stops reading the map at a key that is not larger than the one
		// before, such as the older block of an object that a snapshot keeps.
		if oid := binary.LittleEndian.Uint64(k); !stop && (len(m) == 0 || oid > last) {
			m[oid], last = binary.LittleEndian.Uint64(v[8:]), oid
		} else {
			stop = true
		}
		return true
	}}, binary.LittleEndian.Uint64(b[omapTreeOID:]))
	return m, err
}

// get returns the block of the object oid.
func (m apfsMap) get(oid uint64) (uint64, bool) {
	n, ok := m[oid]
	return n, ok
}

// volumes returns the superblocks of the volumes of the container sb.
func (a *apfs) volumes(sb []byte) ([][]byte, error) {
	m, err := a.objectMap(binary.LittleEndian.Uint64(sb[nxOmapOID:]))
	if err != nil {
		return nil, err
	}
	var vols [][]byte
	for i := range binary.LittleEndian.Uint32(sb[nxMax:]) {
		oid := binary.LittleEndian.Uint64(sb[nxFSOID+8*i:])
		if oid == 0 {
			continue
		}
		n, ok := m.get(oid)
		if !ok {
			return nil, errAPFS
		}
		b, ok := a.object(n, typeVolume)
		if !ok || string(b[objSize:objSize+4]) != "APSB" {
			return nil, errAPFS
		}
		vols = append(vols, b)
	}
	return vols, nil
}

// volume reads the records of the volume whose superblock is sb.
func (a *apfs) volume(sb []byte) (*apfsVolume, error) {
	v := &apfsVolume{inodes: map[uint64]*apfsInode{}, extents: map[uint64]*apfsStream{}}
	v.name, _, _ = strings.Cut(string(sb[fsName:fsName+256]), "\x00")
	m, err := a.objectMap(binary.LittleEndian.Uint64(sb[fsOmapOID:]))
	if err != nil {
		return v, err
	}
	hashed := binary.LittleEndian.Uint64(sb[fsIncompat:])&fsHashedKey != 0
	return v, a.walk(&apfsTree{sub: subFiles, resolve: m.get, visit: func(k, val []byte) bool { return v.record(k, val, hashed) }}, binary.LittleEndian.Uint64(sb[fsTreeOID:]))
}

// record adds a record of the tree of the file system.
func (v *apfsVolume) record(k, val []byte, hashed bool) bool {
	if len(k) < 8 {
		return false
	}
	head := binary.LittleEndian.Uint64(k)
	id := head & (1<<60 - 1)
	if id < v.last {
		return false
	}
	v.last = id
	switch head >> 60 {
	case recInode:
		return len(k) == 8 && v.inode(id, val)
	case recXattr:
		return v.attr(id, k[8:], val)
	case recExtent:
		if len(k) != 16 || len(val) != 24 {
			return false
		}
		s := v.extents[id]
		if s == nil {
			s = &apfsStream{}
			v.extents[id] = s
		}
		e := apfsExtent{binary.LittleEndian.Uint64(val) & (1<<56 - 1), binary.LittleEndian.Uint64(val[8:])}
		s.broken = s.broken || binary.LittleEndian.Uint64(k[8:]) != s.size
		s.runs, s.size = append(s.runs, e), s.size+e.size
	case recDir:
		head := 2
		if hashed {
			head = 4
		}
		if len(k) < 8+head || len(val) < 18 {
			return false
		}
		n := int(binary.LittleEndian.Uint16(k[8:]))
		if hashed {
			n &= 1<<10 - 1
		}
		name, ok := apfsText(k[8+head:], n)
		if !ok {
			return false
		}
		v.entries = append(v.entries, apfsEntry{
			parent: id, id: binary.LittleEndian.Uint64(val), name: name, kind: binary.LittleEndian.Uint16(val[16:]) & 15,
		})
	}
	return true
}

// apfsText returns the text in b, which has n bytes. A zero ends it.
func apfsText(b []byte, n int) (string, bool) {
	if n < 1 || n != len(b) || b[n-1] != 0 {
		return "", false
	}
	return string(b[:n-1]), true
}

// inode adds the inode id.
func (v *apfsVolume) inode(id uint64, b []byte) bool {
	const fixed = 92
	if len(b) < fixed {
		return false
	}
	n := &apfsInode{id: id}
	v.inodes[id], v.order = n, append(v.order, n)
	n.stream = binary.LittleEndian.Uint64(b[8:])
	n.flags = binary.LittleEndian.Uint32(b[68:])
	n.mode = binary.LittleEndian.Uint16(b[80:])
	if binary.LittleEndian.Uint64(b[48:])&inoHasSize != 0 {
		n.real = binary.LittleEndian.Uint64(b[84:])
	}
	if b = b[fixed:]; len(b) < 4 {
		return true
	}
	// The extended fields: the type and the size of each, and then the data
	// of each, which starts at a multiple of 8.
	count, used := int(binary.LittleEndian.Uint16(b)), int(binary.LittleEndian.Uint16(b[2:]))
	b = b[4:]
	if count*4 > len(b) || used != len(b)-count*4 {
		return false
	}
	data := b[count*4:]
	for i := range count {
		size := int(binary.LittleEndian.Uint16(b[i*4+2:]))
		if (size+7)&^7 > len(data) {
			return false
		}
		switch b[i*4] {
		case xfName:
			name, ok := apfsText(data[:size], size)
			if !ok {
				return false
			}
			n.name = name
		case xfDstream:
			if size != 40 {
				return false
			}
			n.size, n.plain = binary.LittleEndian.Uint64(data), true
		}
		data = data[(size+7)&^7:]
	}
	return len(data) == 0
}

// attr adds an extended attribute of the inode id. k is the key after its
// head.
func (v *apfsVolume) attr(id uint64, k, b []byte) bool {
	if len(k) < 2 || len(b) < 4 {
		return false
	}
	name, ok := apfsText(k[2:], int(binary.LittleEndian.Uint16(k)))
	if !ok {
		return false
	}
	flags, size := binary.LittleEndian.Uint16(b), int(binary.LittleEndian.Uint16(b[2:]))
	if b = b[4:]; size != len(b) {
		return false
	}
	at := apfsAttr{name: name}
	switch {
	case flags&xattrEmbedded != 0:
		at.data, at.size, at.inline = b, uint64(size), true
	case flags&xattrStream != 0 && size == 48:
		at.stream, at.size = binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:])
	default:
		return false
	}
	n, ok := v.inodes[id]
	if ok {
		n.attrs = append(n.attrs, at)
	}
	return ok
}
