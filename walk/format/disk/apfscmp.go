//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package disk

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"iter"

	"github.com/xo/magic/compress/lzfse"
)

// The kinds of compression of the attribute com.apple.decmpfs that 7z
// decodes. The kinds 3, 7 and 9 have the data in the attribute. The kinds 4
// and 8 have it in the resource fork, in blocks of 64 KiB. macOS has more
// kinds, such as LZFSE, and 7z writes an empty file for them.
const (
	cmpZlib      = 3
	cmpZlibFork  = 4
	cmpLZVN      = 7
	cmpLZVNFork  = 8
	cmpPlain     = 9
	cmpPlainMark = 0xCC // the byte before the data of kind 9

	cmpBlock = 1 << 16
	cmpHead  = 16
)

// cmpFile is a file that is compressed.
type cmpFile struct {
	kind uint32
	size uint64
	data []byte // the data after the head of the attribute
}

// cmpOpen reads the attribute com.apple.decmpfs of a file whose content has
// the size. It is false for a file that 7z does not decode.
func cmpOpen(b []byte, size uint64) (cmpFile, bool) {
	if len(b) < cmpHead || string(b[:4]) != "fpmc" || binary.LittleEndian.Uint64(b[8:]) != size {
		return cmpFile{}, false
	}
	f := cmpFile{binary.LittleEndian.Uint32(b[4:]), size, b[cmpHead:]}
	switch f.kind {
	case cmpZlibFork, cmpLZVNFork:
		return f, true
	case cmpZlib, cmpLZVN:
		return f, len(f.data) > 0
	case cmpPlain:
		return f, len(f.data) > 0 && f.data[0] == cmpPlainMark
	}
	return f, false
}

// content gives the parts of the file. fork is its resource fork.
func (f *cmpFile) content(fork []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		switch f.kind {
		case cmpZlib, cmpLZVN, cmpPlain:
			b, _ := cmpDecode(f.kind, f.data, int(min(f.size, cmpBlock)))
			yield(b)
			return
		}
		blocks, ok := cmpBlocks(f.kind, fork)
		if !ok || uint64(len(blocks)) != f.size/cmpBlock+min(f.size%cmpBlock, 1) {
			return
		}
		left := f.size
		for _, b := range blocks {
			want := int(min(left, cmpBlock))
			d, ok := cmpDecode(f.kind-1, b, want)
			if !yield(d) || !ok || len(d) != want {
				return
			}
			left -= uint64(want)
		}
	}
}

// cmpBlocks returns the blocks in a resource fork.
func cmpBlocks(kind uint32, b []byte) ([][]byte, bool) {
	var blocks [][]byte
	if len(b) < 8 {
		return nil, false
	}
	if kind == cmpLZVNFork {
		// A table of offsets, which ends where the first block starts.
		n := uint64(binary.LittleEndian.Uint32(b))
		if n%4 != 0 || n > uint64(len(b)) {
			return nil, false
		}
		for t := b[:n]; len(t) >= 8; t = t[4:] {
			from, to := binary.LittleEndian.Uint32(t), binary.LittleEndian.Uint32(t[4:])
			if from > to || uint64(to) > uint64(len(b)) {
				return nil, false
			}
			blocks = append(blocks, b[from:to])
		}
		return blocks, true
	}
	// A resource with zlib data: its size, the count of the blocks, and the
	// offset and the size of each. 7z takes no fork with other data in it.
	const head, foot = 256, 50 // the resource, and its map after it
	if len(b) < head+8 {
		return nil, false
	}
	size := binary.BigEndian.Uint32(b[8:])
	if binary.BigEndian.Uint32(b) != head || binary.BigEndian.Uint32(b[4:]) != head+size || binary.BigEndian.Uint32(b[12:]) != foot ||
		uint64(len(b)) != head+uint64(size)+foot || size < 8 || binary.BigEndian.Uint32(b[head:]) != size-4 {
		return nil, false
	}
	b = b[head+4 : head+size]
	count := uint64(binary.LittleEndian.Uint32(b))
	at := 4 + 8*count // the blocks follow each other
	if at > uint64(len(b)) {
		return nil, false
	}
	for t := b[4:at]; len(t) > 0; t = t[8:] {
		from, n := uint64(binary.LittleEndian.Uint32(t)), uint64(binary.LittleEndian.Uint32(t[4:]))
		if from != at || at+n > uint64(len(b)) {
			return nil, false
		}
		at += n
		blocks = append(blocks, b[from:at])
	}
	return blocks, at == uint64(len(b))
}

// cmpDecode decodes a block of kind 3, 7 or 9 to at most size bytes. A block
// that would not get smaller is stored after one byte. It is false after a
// fault.
func cmpDecode(kind uint32, b []byte, size int) ([]byte, bool) {
	if len(b) == 0 {
		return nil, false
	}
	if kind == cmpPlain || kind == cmpZlib && b[0]&0x0F == 0x0F || kind == cmpLZVN && b[0] == 0x06 {
		return b[1:min(size+1, len(b))], true
	}
	if kind == cmpZlib {
		r, err := zlib.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, false
		}
		// One more byte gets to the checksum at the end.
		d, err := io.ReadAll(io.LimitReader(r, int64(size)+1))
		return d[:min(size, len(d))], err == nil && len(d) <= size
	}
	if d, err := lzvnDecode(b, size); err == nil {
		return d, true
	}
	// The data has a fault. 7z cuts the match that goes past the end of the
	// block, so the decoder gets room for one more.
	const longest = 271 + 3
	d, _ := lzvnDecode(b, size+longest)
	return d[:min(size, len(d))], false
}

// lzvnDecode decodes the LZVN data b, which has size bytes. The decoder reads
// it in a block of LZFSE.
func lzvnDecode(b []byte, size int) ([]byte, error) {
	w := append([]byte("bvxn"), make([]byte, 8)...)
	binary.LittleEndian.PutUint32(w[4:], uint32(size))
	binary.LittleEndian.PutUint32(w[8:], uint32(len(b)))
	d, err := lzfse.Decode(nil, append(append(w, b...), "bvx$"...), size)
	if err != nil {
		return d, fmt.Errorf("decoding LZVN: %w", err)
	}
	return d, nil
}
