// Copyright (c) 2004 - 2018, Intel Corporation. All rights reserved.
// Under the BSD-2-Clause-Patent license, in LICENSE.
//
// This file translates BaseTools/Source/C/Common/Decompress.c of EDK II, at
// commit 46548b1adac82211d8d11da12dd914f41e7aa775. The port differs from it
// in these places:
//
//   - The output grows with the data that is decoded. EDK II takes the
//     memory for the size that the header declares.
//   - A bad table of the code of literals and lengths is an error, as in
//     uefi-firmware-parser. EDK II goes on with it.
//   - A walk through a tree that finds no symbol is an error. In EDK II it
//     does not end, or it reads outside of the tree.

// Package tiano decodes the two compressions of EFI firmware, which the
// firmware of EDK II names EFI 1.1 and Tiano. They are the same but for the
// number of bits of one field. A compressed section of a firmware volume and
// an option ROM hold them.
//
// Both are an LZ77 encoding with Huffman codes, close to the method lh5 of
// LHA. A header of 8 bytes gives the number of the compressed bytes and of
// the bytes that they decode to. The data does not name its variant. A
// caller that does not know it tries one after the other.
//
// They are not formats of libmagic, so the package does not register with
// github.com/xo/magic/compress.
package tiano

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// The errors of Decode. Decode wraps them with the reason.
var (
	// ErrCorrupt reports data that is not valid.
	ErrCorrupt = errors.New("tiano: corrupt data")
	// ErrLimit reports data that decodes to more bytes than the limit.
	ErrLimit = errors.New("tiano: data over the limit")
)

// Variant is one of the two compressions.
type Variant int

// The variants. Tiano has a wider field for a table of distances, so it can
// reach further back.
const (
	EFI Variant = iota
	Tiano
)

// headerSize is the size of the header of the data.
const headerSize = 8

// Size returns the number of bytes that the header of src declares for the
// decoded data. It reports false when src is shorter than its header says.
// The number is not checked against the data.
func Size(src []byte) (int64, bool) {
	if len(src) < headerSize {
		return 0, false
	}
	comp := binary.LittleEndian.Uint32(src)
	if uint64(comp) > uint64(len(src)-headerSize) {
		return 0, false
	}
	return int64(binary.LittleEndian.Uint32(src[4:])), true
}

// Decode decodes the data at the start of src. It ignores the bytes after
// the compressed data. It returns an error that wraps ErrLimit when the
// header declares more than limit bytes.
//
// The compressed data that ends too early goes on with bits of 0, as in EDK
// II. The memory that Decode takes grows with the output, and not with the
// declared size.
func Decode(src []byte, v Variant, limit int) ([]byte, error) {
	size, ok := Size(src)
	if !ok {
		return nil, fmt.Errorf("%w: the data is shorter than its header says", ErrCorrupt)
	}
	if size > int64(limit) {
		return nil, fmt.Errorf("%w: %d bytes", ErrLimit, limit)
	}
	d := &decoder{pbit: 4}
	if v == Tiano {
		d.pbit = 5
	}
	comp := int(binary.LittleEndian.Uint32(src))
	d.src = src[headerSize : headerSize+comp]
	return d.decode(int(size))
}

// The sizes of the sets of symbols: c is the set of the literals and of the
// lengths, t is the set of the lengths of the codes of c, and p is the set
// of the distances.
const (
	maxMatch  = 256
	threshold = 3
	nc        = 0xFF + maxMatch + 2 - threshold
	cbit      = 9
	nt        = 16 + 3
	tbit      = 5
	np        = 1<<5 - 1
	npt       = max(nt, np)

	cTableBits = 12
	pTableBits = 8
)

// decoder is SCRATCH_DATA.
type decoder struct {
	src  []byte
	acc  uint64 // the bits that are read, from the highest bit
	n    int    // the number of bits in acc
	pbit int    // mPbit

	block uint16 // the number of the symbols that are left in the block

	left, right [2*nc - 1]uint16
	cLen        [nc]uint8
	// A block with one distance can name the symbol 31, whose code has no
	// bits.
	ptLen   [npt + 1]uint8
	cTable  [1 << cTableBits]uint16
	ptTable [1 << pTableBits]uint16
}

// peek returns the next 32 bits. After the end of the source it gives zeros.
func (d *decoder) peek() uint32 {
	if d.n < 32 {
		d.fill()
	}
	return uint32(d.acc >> 32)
}

func (d *decoder) fill() {
	if len(d.src) >= 4 {
		d.acc |= uint64(binary.BigEndian.Uint32(d.src)) << (32 - d.n)
		d.src = d.src[4:]
		d.n += 32
		return
	}
	for d.n < 32 {
		var b byte
		if len(d.src) > 0 {
			b, d.src = d.src[0], d.src[1:]
		}
		d.acc |= uint64(b) << (56 - d.n)
		d.n += 8
	}
}

// skip is FillBuf: it drops n bits, at most 32.
func (d *decoder) skip(n int) {
	if d.n < n {
		d.fill()
	}
	d.acc <<= n
	d.n -= n
}

// bits is GetBits: it returns the next n bits, from 1 to 32.
func (d *decoder) bits(n int) uint32 {
	v := d.peek() >> (32 - n)
	d.skip(n)
	return v
}

// makeTable is MakeTable. It fills table, which has 1<<tableBits entries,
// for the codes whose lengths lens holds, and the tree for the longer codes.
func (d *decoder) makeTable(lens []uint8, tableBits int, table []uint16) error {
	var count, weight [17]uint16
	var start [18]uint16
	for _, l := range lens {
		if l > 16 {
			return fmt.Errorf("%w: a code of %d bits", ErrCorrupt, l)
		}
		count[l]++
	}
	for i := 1; i <= 16; i++ {
		start[i+1] = start[i] + count[i]<<(16-i)
	}
	if start[17] != 0 {
		return fmt.Errorf("%w: a set of codes that is not complete", ErrCorrupt)
	}
	ju := 16 - tableBits
	for i := 1; i <= 16; i++ {
		if i <= tableBits {
			start[i] >>= ju
			weight[i] = 1 << (tableBits - i)
		} else {
			weight[i] = 1 << (16 - i)
		}
	}
	if i := int(start[tableBits+1] >> ju); i != 0 {
		clear(table[i:])
	}
	avail := uint16(len(lens))
	mask := uint16(1) << (15 - tableBits)
	for sym, l := range lens {
		if l == 0 {
			continue
		}
		next := start[l] + weight[l]
		if int(l) <= tableBits {
			if start[l] >= next || int(next) > len(table) {
				return fmt.Errorf("%w: a set of codes that is too large", ErrCorrupt)
			}
			for i := start[l]; i < next; i++ {
				table[i] = uint16(sym)
			}
			start[l] = next
			continue
		}
		code := start[l]
		p := &table[code>>ju]
		for range int(l) - tableBits {
			if *p == 0 {
				if int(avail) >= len(d.left) {
					return fmt.Errorf("%w: a tree that is too large", ErrCorrupt)
				}
				d.left[avail], d.right[avail] = 0, 0
				*p = avail
				avail++
			}
			// The tree has no node past avail, but a table of codes that
			// is too large can lead to the symbol of a shorter code.
			if code&mask != 0 {
				p = &d.right[*p]
			} else {
				p = &d.left[*p]
			}
			code <<= 1
		}
		*p = uint16(sym)
		start[l] = next
	}
	return nil
}

// symbol finds the symbol below limit that starts at the next bit. The table
// has 1<<tableBits entries.
func (d *decoder) symbol(table []uint16, tableBits, limit int) (int, error) {
	buf := d.peek()
	v := int(table[buf>>(32-tableBits)])
	if v < limit {
		return v, nil
	}
	mask := uint32(1) << (31 - tableBits)
	for steps := 0; v >= limit; steps++ {
		if steps == 64 || v >= len(d.left) {
			return 0, fmt.Errorf("%w: a code that is not in the tree", ErrCorrupt)
		}
		if buf&mask != 0 {
			v = int(d.right[v])
		} else {
			v = int(d.left[v])
		}
		mask >>= 1
	}
	return v, nil
}

// distance is DecodeP.
func (d *decoder) distance() (int64, error) {
	v, err := d.symbol(d.ptTable[:], pTableBits, np)
	if err != nil {
		return 0, err
	}
	d.skip(int(d.ptLen[v]))
	if v > 1 {
		return 1<<(v-1) + int64(d.bits(v-1)), nil
	}
	return int64(v), nil
}

// readPTLen is ReadPTLen: it reads the codes of the set t or of the set p,
// which has n symbols. After the symbol number special, a field of 2 bits
// gives a number of codes of no bits.
func (d *decoder) readPTLen(n, nbit, special int) error {
	number := int(d.bits(nbit))
	if number == 0 {
		c := uint16(d.bits(nbit))
		for i := range d.ptTable {
			d.ptTable[i] = c
		}
		clear(d.ptLen[:n])
		return nil
	}
	i := 0
	for i < number && i < npt {
		buf := d.peek()
		c := int(buf >> 29)
		if c == 7 {
			for mask := uint32(1) << 28; mask&buf != 0; mask >>= 1 {
				c++
			}
		}
		if c < 7 {
			d.skip(3)
		} else {
			d.skip(c - 3)
		}
		d.ptLen[i] = uint8(c)
		i++
		if i == special {
			for k := d.bits(2); k > 0 && i < npt; k-- {
				d.ptLen[i] = 0
				i++
			}
		}
	}
	if i < n {
		clear(d.ptLen[i:n])
	}
	return d.makeTable(d.ptLen[:n], pTableBits, d.ptTable[:])
}

// readCLen is ReadCLen: it reads the codes of the set c.
func (d *decoder) readCLen() error {
	number := int(d.bits(cbit))
	if number == 0 {
		c := uint16(d.bits(cbit))
		clear(d.cLen[:])
		for i := range d.cTable {
			d.cTable[i] = c
		}
		return nil
	}
	i := 0
	for i < number && i < nc {
		c, err := d.symbol(d.ptTable[:], pTableBits, nt)
		if err != nil {
			return err
		}
		d.skip(int(d.ptLen[c]))
		if c > 2 {
			d.cLen[i] = uint8(c - 2)
			i++
			continue
		}
		run := 1
		switch c {
		case 1:
			run = int(d.bits(4)) + 3
		case 2:
			run = int(d.bits(cbit)) + 20
		}
		for ; run > 0 && i < nc; run-- {
			d.cLen[i] = 0
			i++
		}
	}
	clear(d.cLen[i:])
	return d.makeTable(d.cLen[:], cTableBits, d.cTable[:])
}

// next is DecodeC: it returns the next literal or length, and starts a block
// when the last one ended.
func (d *decoder) next() (int, error) {
	if d.block == 0 {
		d.block = uint16(d.bits(16))
		if err := d.readPTLen(nt, tbit, 3); err != nil {
			return 0, err
		}
		if err := d.readCLen(); err != nil {
			return 0, err
		}
		if err := d.readPTLen(np, d.pbit, -1); err != nil {
			return 0, err
		}
	}
	// A block of 0 symbols has 65536 of them.
	d.block--
	c, err := d.symbol(d.cTable[:], cTableBits, nc)
	if err != nil {
		return 0, err
	}
	d.skip(int(d.cLen[c]))
	return c, nil
}

// decode is Decode: it returns the size bytes of the data.
func (d *decoder) decode(size int) ([]byte, error) {
	var dst []byte
	for len(dst) < size {
		c, err := d.next()
		if err != nil {
			return dst, err
		}
		if c < 256 {
			dst = append(dst, byte(c))
			continue
		}
		dist, err := d.distance()
		if err != nil {
			return dst, err
		}
		from := int64(len(dst)) - dist - 1
		if from < 0 {
			return dst, fmt.Errorf("%w: a match of %d bytes back at byte %d", ErrCorrupt, dist+1, len(dst))
		}
		n := min(c-(256-threshold), size-len(dst))
		dst = slices.Grow(dst, n)
		for i := range n {
			dst = append(dst, dst[int(from)+i])
		}
	}
	return dst, nil
}
