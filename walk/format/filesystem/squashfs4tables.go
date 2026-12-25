//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package filesystem

// sqfsNoTable is the offset of a table that the image does not have.
const sqfsNoTable = 1<<64 - 1

// checkTables makes the checks of sasquatch on the superblock h and on the
// tables of an image of 4.0. They come from its output for damaged images.
// sasquatch stops when a table does not end where the next one starts, or
// when a table that it reads does not have the size that its count gives.
func (s *sqfs) checkTables(h []byte) error {
	o := s.order
	if s.blockSize < 4096 || o.Uint16(h[22:]) > 20 || s.blockSize != 1<<o.Uint16(h[22:]) || o.Uint16(h[30:]) != 0 {
		return errSquashFS
	}
	if err := s.checkOptions(); err != nil {
		return err
	}
	end := uint64(len(s.img))
	if xattr := o.Uint64(h[56:]); xattr != sqfsNoTable {
		if xattr > end || end-xattr < 16 {
			return errSquashFS
		}
		start, ids := o.Uint64(s.img[xattr:]), int(o.Uint32(s.img[xattr+8:]))
		if ids == 0 {
			return errSquashFS
		}
		first, err := s.checkTable(xattr+16, end, 16*ids, true)
		if err != nil || start > first {
			return errSquashFS
		}
		// The names and the values are metadata, up to the first table.
		for pos := start; pos < first; {
			_, next, err := s.metaBlock(int(pos))
			if err != nil {
				return err
			}
			pos = uint64(next)
		}
		end = start
	}
	end, err := s.checkTable(o.Uint64(h[48:]), end, 4*s.idCount, true)
	if err != nil {
		return err
	}
	if lookup := o.Uint64(h[88:]); lookup != sqfsNoTable {
		// sasquatch does not read the blocks of this table.
		if end, err = s.checkTable(lookup, end, 8*s.inodeCount, false); err != nil {
			return err
		}
	}
	if s.fragCount > 0 {
		if end, err = s.checkTable(o.Uint64(h[80:]), end, 16*s.fragCount, true); err != nil {
			return err
		}
	}
	if s.inodeTable < 0 || s.inodeTable >= s.dirTable || uint64(s.dirTable) > end {
		return errSquashFS
	}
	return nil
}

// checkOptions reads the options of the compressor, which are the block
// after the superblock when the image has them. LZ4 always has them.
func (s *sqfs) checkOptions() error {
	const lz4 = 5
	if s.flags&sqfsCompOptions == 0 {
		if s.comp == lz4 {
			return errSquashFS
		}
		return nil
	}
	b, _, err := s.metaBlock(96)
	if err != nil {
		return err
	}
	if s.comp == lz4 && (len(b) < 8 || s.order.Uint32(b) != 1) {
		return errSquashFS
	}
	return nil
}

// checkTable checks a table of size bytes. Its index, at the offset index,
// holds the offset of each block of 8 KiB, and must end at end. When read is
// set, each block must decode to its size. checkTable returns the offset of the
// first block.
func (s *sqfs) checkTable(index, end uint64, size int, read bool) (uint64, error) {
	n := uint64(size+8191) / 8192
	if n == 0 || index > end || end-index != 8*n {
		return 0, errSquashFS
	}
	first := s.order.Uint64(s.img[index:])
	if first >= index {
		return 0, errSquashFS
	}
	if !read {
		return first, nil
	}
	for i := range n {
		pos := s.order.Uint64(s.img[index+8*i:])
		if pos >= index {
			return 0, errSquashFS
		}
		b, _, err := s.metaBlock(int(pos))
		if err != nil {
			return 0, err
		}
		if len(b) != min(8192, size-int(i)*8192) {
			return 0, errSquashFS
		}
	}
	return first, nil
}

// metaBlock reads the block of metadata at pos, and returns the offset after
// it.
func (s *sqfs) metaBlock(pos int) ([]byte, int, error) {
	head := 2
	if s.flags&sqfsCheck != 0 {
		head = 3 // a byte of a check, which no image of 4.0 has
	}
	if pos < 0 || pos+head > len(s.img) {
		return nil, 0, errSquashFS
	}
	h := int(s.order.Uint16(s.img[pos:]))
	start := pos + head
	end := start + h&0x7FFF
	if end > len(s.img) || end == start || end-start > 8192 {
		return nil, 0, errSquashFS
	}
	b := s.img[start:end]
	if h&0x8000 != 0 {
		return b, end, nil
	}
	b, err := s.decompress(b, 8192)
	if err != nil {
		return nil, 0, err
	}
	return b, end, nil
}

// checkInode checks the numbers in the head of an inode against the counts of
// the superblock.
func (s *sqfs) checkInode(h []byte) error {
	o := s.order
	if number := int(o.Uint32(h[12:])); number > s.inodeCount {
		return errSquashFS
	}
	if int(o.Uint16(h[4:])) >= s.idCount || int(o.Uint16(h[6:])) >= s.idCount {
		return errSquashFS
	}
	return nil
}
