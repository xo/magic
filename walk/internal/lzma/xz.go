//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package lzma

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"math"
	"slices"

	"github.com/xo/magic/walk/internal/bcj"
)

// ErrXZ is the error of an xz stream with a header that is not valid.
var ErrXZ = errors.New("lzma: a header of xz that is not valid")

// The parts of the xz format.
const (
	xzHeaderSize = 12
	xzMagic      = "\xFD7zXZ\x00"
	xzLZMA2      = 0x21
	xzMaxFilters = 4
)

// xzFilter is a filter of a block.
type xzFilter struct {
	id    uint64
	props []byte
}

// xzBlock is the header of a block. A size is -1 when the header does not
// give it.
type xzBlock struct {
	packed, unpacked int64
	filters          []xzFilter
}

// xzNumber reads a number of xz: 7 bits in each byte, the low ones first, and
// at most 9 bytes.
func xzNumber(b []byte) (uint64, []byte, bool) {
	v, n := binary.Uvarint(b)
	if n <= 0 || n > 9 || n > 1 && b[n-1] == 0 {
		return 0, nil, false
	}
	return v, b[n:], true
}

// xzBlockHeader reads the header of a block, which b holds whole.
func xzBlockHeader(b []byte) (xzBlock, bool) {
	h := xzBlock{packed: -1, unpacked: -1}
	end := len(b) - 4
	if crc32.ChecksumIEEE(b[:end]) != binary.LittleEndian.Uint32(b[end:]) || b[1]&0x3C != 0 {
		return h, false
	}
	flags, rest := b[1], b[2:end]
	for _, s := range []struct {
		bit  byte
		size *int64
	}{{0x40, &h.packed}, {0x80, &h.unpacked}} {
		if flags&s.bit == 0 {
			continue
		}
		v, r, ok := xzNumber(rest)
		if !ok {
			return h, false
		}
		*s.size, rest = int64(v), r
	}
	for range flags&(xzMaxFilters-1) + 1 {
		id, r, ok := xzNumber(rest)
		if !ok {
			return h, false
		}
		n, r, ok := xzNumber(r)
		if !ok || n > uint64(len(r)) {
			return h, false
		}
		h.filters = append(h.filters, xzFilter{id, r[:n]})
		rest = r[n:]
	}
	for _, c := range rest {
		if c != 0 {
			return h, false
		}
	}
	return h, true
}

// xzOpens reports whether 7z opens src as xz: the header of the stream and of
// its first block, or the start of the index, must be valid.
func xzOpens(src []byte) bool {
	if !xzHeader(src) {
		return false
	}
	b := src[xzHeaderSize:]
	if len(b) == 0 || b[0] == 0 {
		return len(b) > 0
	}
	size := (int(b[0]) + 1) * 4
	if size > len(b) {
		return false
	}
	_, ok := xzBlockHeader(b[:size])
	return ok
}

// xzHeader reports whether src starts with the header of a stream.
func xzHeader(src []byte) bool {
	return len(src) >= xzHeaderSize && string(src[:6]) == xzMagic && src[6] == 0 && src[7] <= 15 &&
		crc32.ChecksumIEEE(src[6:8]) == binary.LittleEndian.Uint32(src[8:])
}

// DecodeXZ decodes the xz streams in src to w, as 7z does. On an error, w has
// every byte that 7z writes before the fault. When 7z cannot open the first
// stream, it looks for the next one that it can open.
func DecodeXZ(w io.Writer, src []byte) error {
	for !xzOpens(src) {
		i := bytes.Index(src[min(1, len(src)):], []byte(xzMagic))
		if i < 0 {
			return ErrXZ
		}
		src = src[1+i:]
	}
	for first := true; ; first = false {
		// Zeros can stand between two streams, 4 at a time.
		for !first && len(src) >= 4 && binary.LittleEndian.Uint32(src) == 0 {
			src = src[4:]
		}
		if len(src) == 0 && !first {
			return nil
		}
		n, err := DecodeStream(w, src)
		if err != nil {
			return err
		}
		src = src[n:]
	}
}

// xzCheck is the check of a block: its size, and the function that makes it,
// or nil for a check that 7z does not know.
func xzCheck(kind byte) (int, hash.Hash) {
	switch kind {
	case 0:
		return 0, nil
	case 1:
		return 4, crc32.NewIEEE()
	case 4:
		return 8, crc64.New(crc64.MakeTable(crc64.ECMA))
	case 10:
		return 32, sha256.New()
	}
	return 4 << ((kind - 1) / 3), nil
}

// xzWriter counts the bytes of a block, and adds them to its check.
type xzWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

// Write is the method of io.Writer.
func (x *xzWriter) Write(p []byte) (int, error) {
	if x.h != nil {
		_, _ = x.h.Write(p) // a hash gives no error
	}
	x.n += int64(len(p))
	return x.w.Write(p) //nolint:wrapcheck // Decode2 wraps the error
}

// xzMatches reports whether sum holds the check of the block. The two kinds
// of CRC are in little-endian order in xz.
func (x *xzWriter) xzMatches(sum []byte) bool {
	if x.h == nil {
		return true
	}
	got := x.h.Sum(nil)
	if len(got) <= 8 {
		slices.Reverse(got)
	}
	return bytes.Equal(got, sum)
}

// Filtered reports whether the first block of the xz stream at the start of
// src has a filter before LZMA2. compress/xz does not decode such a stream.
func Filtered(src []byte) bool {
	if !xzOpens(src) || src[xzHeaderSize] == 0 {
		return false
	}
	return src[xzHeaderSize+1]&(xzMaxFilters-1) > 0
}

// DecodeStream decodes the one stream at the start of src to w, and returns
// its size. It checks the whole stream. A block with a wrong check is an
// error, and w has the block, as 7z writes it.
func DecodeStream(w io.Writer, src []byte) (int, error) {
	if !xzHeader(src) {
		return 0, ErrXZ
	}
	pos := xzHeaderSize
	var records []uint64 // the unpadded size and the size of each block
	for {
		if pos >= len(src) {
			return pos, xzCut(pos)
		}
		if src[pos] == 0 {
			break
		}
		size := (int(src[pos]) + 1) * 4
		if pos+size > len(src) {
			return pos, xzCut(pos)
		}
		h, ok := xzBlockHeader(src[pos : pos+size])
		if !ok {
			return pos, fmt.Errorf("%w: a block at %d", ErrXZ, pos)
		}
		n, sizes, err := h.decode(w, src[pos+size:], src[7])
		if err != nil {
			return pos, err
		}
		records = append(records, uint64(size)+sizes[0], sizes[1])
		pos += size + n
	}
	n, err := xzIndex(src[pos:], src[6:8], records)
	return pos + n, err
}

// decode decodes the data b of a block, with its padding and its check of the
// kind check. It returns the bytes of b that it read, the size of the data
// with the check and without the padding, and the size of the output.
func (h *xzBlock) decode(w io.Writer, b []byte, check byte) (int, [2]uint64, error) {
	var sizes [2]uint64
	last := h.filters[len(h.filters)-1]
	if last.id != xzLZMA2 || len(last.props) != 1 {
		return 0, sizes, fmt.Errorf("%w: a filter %#x", ErrXZ, last.id)
	}
	checkSize, sum := xzCheck(check)
	out := &xzWriter{w: w, h: sum}
	// The filters run from the last one to the first.
	var next io.Writer = out
	var filters []*bcj.Writer
	for _, f := range h.filters[:len(h.filters)-1] {
		c, ok := bcj.NewAt(f.id, f.props)
		if !ok {
			return 0, sizes, fmt.Errorf("%w: a filter %#x", ErrXZ, f.id)
		}
		fw := &bcj.Writer{C: c, W: next}
		filters = append(filters, fw)
		next = fw
	}
	n, err := Decode2(next, b, last.props[0], math.MaxInt64, true)
	if err != nil {
		return n, sizes, err
	}
	for _, f := range slices.Backward(filters) {
		if err := f.Flush(); err != nil {
			return n, sizes, fmt.Errorf("writing a block of xz: %w", err)
		}
	}
	if h.packed >= 0 && int64(n) != h.packed || h.unpacked >= 0 && out.n != h.unpacked {
		return n, sizes, fmt.Errorf("%w: a block with a wrong size", ErrCorrupt)
	}
	pad := (4 - n%4) % 4
	if n+pad+checkSize > len(b) {
		return n, sizes, xzCut(n)
	}
	for _, c := range b[n : n+pad] {
		if c != 0 {
			return n, sizes, fmt.Errorf("%w: padding that is not zero", ErrCorrupt)
		}
	}
	sizes = [2]uint64{uint64(n + checkSize), uint64(out.n)}
	n += pad + checkSize
	if !out.xzMatches(b[n-checkSize : n]) {
		return n, sizes, fmt.Errorf("%w: a block with a wrong check", ErrCorrupt)
	}
	return n, sizes, nil
}

// xzIndex reads the index at the start of b, and the footer after it. It
// holds that they have the sizes of the blocks and the flags of the header,
// and returns the size of the two.
func xzIndex(b, flags []byte, records []uint64) (int, error) {
	count, rest, ok := xzNumber(b[1:])
	if !ok || count != uint64(len(records)/2) {
		return 0, fmt.Errorf("%w: an index of %d blocks, and the stream has %d", ErrXZ, count, len(records)/2)
	}
	for _, size := range records {
		var n uint64
		if n, rest, ok = xzNumber(rest); !ok || n != size {
			return 0, fmt.Errorf("%w: an index with a wrong size", ErrXZ)
		}
	}
	n := len(b) - len(rest)
	for ; n%4 != 0; n++ {
		if n >= len(b) || b[n] != 0 {
			return 0, fmt.Errorf("%w: an index with bad padding", ErrXZ)
		}
	}
	if n+4+xzHeaderSize > len(b) {
		return 0, xzCut(len(b))
	}
	foot := b[n+4:]
	if crc32.ChecksumIEEE(b[:n]) != binary.LittleEndian.Uint32(b[n:]) ||
		crc32.ChecksumIEEE(foot[4:10]) != binary.LittleEndian.Uint32(foot) ||
		int64(binary.LittleEndian.Uint32(foot[4:])) != int64(n/4) ||
		!bytes.Equal(foot[8:10], flags) || string(foot[10:12]) != "YZ" {
		return 0, fmt.Errorf("%w: a bad index or footer", ErrXZ)
	}
	return n + 4 + xzHeaderSize, nil
}

// xzCut is the error of a stream that ends too early.
func xzCut(pos int) error {
	return fmt.Errorf("lzma: reading xz at %d: %w", pos, io.ErrUnexpectedEOF)
}
