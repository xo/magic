// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/rar15_40/write/recovery.rs and SectorParity of
// src/rar15_40.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package recovery

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/bits"
)

// The recovery record of RAR 2.0 to 4.x cuts what it protects into sectors of
// 512 bytes. It holds a tag for each sector, and then parity sectors. Parity
// sector p is the XOR of every sector whose index leaves p when divided by the
// number of parity sectors. A last short sector counts with zeros after it.

const (
	// Sector is the unit of the recovery records of RAR 2.0 to 4.x.
	Sector = 512
	// tagSize is the CRC of one sector.
	tagSize = 2

	protectHead     = 0x78
	longBlock       = 0x8000
	skipIfUnknown   = 0x4000
	protectHeadSize = 26
)

func sectorsOf(size int64) int64 {
	n := size / Sector
	if size%Sector != 0 {
		n++
	}
	return n
}

// ParitySectors gives the parity sectors of the record that protects size bytes
// with some percentage of recovery data.
//
// The percentage pays for the tags as well, which RAR counts in thousands of
// bytes against kibibytes of archive. Neither is documented. rars read both off
// the output of RAR 3.93. RAR never makes more parity sectors than there are
// sectors, but it rounds five or more up to an odd number after that.
func ParitySectors(size int64, percent int) int64 {
	if size <= 0 || percent < 0 {
		return 0
	}
	sectors := sectorsOf(size)
	// Every percentage from 150 up gives the limit. The product takes 128 bits.
	high, low := bits.Mul64(uint64(size), uint64(min(percent, 150)))
	quotient, _ := bits.Div64(high, low, 100)
	budget := int64(min(quotient, math.MaxInt64))
	requested := max(budget-sectors*2*1024/1000, 0)/Sector + 2
	parity := min(requested, sectors)
	if parity >= 5 {
		parity |= 1
	}
	return parity
}

// PercentOf gives the smallest percentage that gives a number of parity
// sectors, or 100 if no smaller one does. A record names its sectors, but not
// its percentage.
func PercentOf(size, parity int64) int {
	for percent := 1; percent < 100; percent++ {
		if ParitySectors(size, percent) >= parity {
			return percent
		}
	}
	return 100
}

// RecordSize3 gives the size of the data of a record of RAR 2.0 to 4.x that
// protects size bytes with a number of parity sectors.
func RecordSize3(size, parity int64) int64 {
	return sectorsOf(size)*tagSize + parity*Sector
}

// ProtectHeader gives the PROTECT_HEAD block that comes before the data of a
// RAR 2.x record. It fails with ErrRecordSize if the fields cannot hold the
// record.
func ProtectHeader(size, parity int64) ([]byte, error) {
	data := RecordSize3(size, parity)
	if parity > math.MaxUint16 || data > math.MaxUint32 {
		return nil, ErrRecordSize
	}
	h := make([]byte, 0, protectHeadSize)
	h = append(h, 0, 0, protectHead)
	h = binary.LittleEndian.AppendUint16(h, longBlock|skipIfUnknown)
	h = binary.LittleEndian.AppendUint16(h, protectHeadSize)
	h = binary.LittleEndian.AppendUint32(h, uint32(data))
	// The unpacker version of the archive that it protects.
	h = append(h, 20)
	h = binary.LittleEndian.AppendUint16(h, uint16(parity))
	h = binary.LittleEndian.AppendUint32(h, uint32(sectorsOf(size)))
	h = append(h, protectMark...)
	binary.LittleEndian.PutUint16(h, uint16(crc32.ChecksumIEEE(h[2:])))
	return h, nil
}

const protectMark = "Protect!"

// ServiceExtra gives the extra field of the RR service header that comes before
// the data of a RAR 3.x record. It fails with ErrRecordSize if the field cannot
// hold the record.
func ServiceExtra(size, parity int64) ([]byte, error) {
	if parity > math.MaxUint32 {
		return nil, ErrRecordSize
	}
	extra := append(make([]byte, 0, 20), "Protect+"...)
	extra = binary.LittleEndian.AppendUint32(extra, uint32(parity))
	return binary.LittleEndian.AppendUint64(extra, uint64(sectorsOf(size))), nil
}

// Written3 tells what EncodeRecord3 wrote.
type Written3 struct {
	Written
	// ServiceCRC32 is the checksum that the RR service header of RAR 3.x
	// stores. RAR starts it from 0xf0000000 and not from nothing.
	ServiceCRC32 uint32
}

// EncodeRecord3 writes the data of the recovery record that protects the first
// size bytes of body, with a number of parity sectors that ParitySectors gave.
// The data is the same for RAR 2.x and RAR 3.x. If the record exceeds the
// memory limit, the encoder reads body more than once.
func EncodeRecord3(w io.Writer, body io.ReaderAt, size, parity int64, o EncodeOptions) (Written3, error) {
	if size <= 0 || parity <= 0 {
		return Written3{}, fmt.Errorf("%w: a recovery record needs something to protect", ErrRecord)
	}
	out := Written3{ServiceCRC32: 0xf0000000}
	write := func(b []byte) error {
		out.Size += int64(len(b))
		out.CRC32 = crc32.Update(out.CRC32, crc32.IEEETable, b)
		out.ServiceCRC32 = crc32.Update(out.ServiceCRC32, crc32.IEEETable, b)
		_, err := w.Write(b)
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	e := &sectorReader{r: body, size: size, slots: parity, buf: make([]byte, 4*bufferSize)}
	sectors := sectorsOf(size)
	limit := min(o.memory(), math.MaxInt)

	// With enough memory, one read of the body gives the tags and the parity.
	if RecordSize3(size, parity) <= limit {
		tags := make([]byte, 0, sectors*tagSize)
		sums := make([]byte, parity*Sector)
		err := e.each(0, parity, func(i int64, sector []byte) {
			tags = appendTag(tags, sector)
			slot := sums[i%parity*Sector:][:Sector]
			subtle.XORBytes(slot, slot, sector)
		})
		if err != nil {
			return Written3{}, err
		}
		if err := write(tags); err != nil {
			return Written3{}, err
		}
		err = write(sums) // This changes out.
		return out, err
	}

	// Otherwise it takes one read for the tags, and one for each part of the
	// parity.
	var failed error
	tags := make([]byte, 0, bufferSize)
	err := e.each(0, parity, func(_ int64, sector []byte) {
		if tags = appendTag(tags, sector); len(tags) == cap(tags) && failed == nil {
			failed = write(tags)
			tags = tags[:0]
		}
	})
	if err == nil {
		err = failed
	}
	if err == nil {
		err = write(tags)
	}
	if err != nil {
		return Written3{}, err
	}
	window := min(max(limit/Sector, 1), parity)
	sums := make([]byte, window*Sector)
	for first := int64(0); first < parity; first += window {
		last := min(first+window, parity)
		clear(sums)
		err := e.each(first, last, func(i int64, sector []byte) {
			slot := sums[(i%parity-first)*Sector:][:Sector]
			subtle.XORBytes(slot, slot, sector)
		})
		if err != nil {
			return Written3{}, err
		}
		if err := write(sums[:(last-first)*Sector]); err != nil {
			return Written3{}, err
		}
	}
	return out, nil
}

// appendTag appends the tag of a sector, which is the low half of its CRC32
// before the last step.
func appendTag(b, sector []byte) []byte {
	return binary.LittleEndian.AppendUint16(b, uint16(^crc32.ChecksumIEEE(sector)))
}

// sectorReader reads protected bytes as whole sectors.
type sectorReader struct {
	r     io.ReaderAt
	size  int64
	slots int64
	buf   []byte
}

// each gives visit the sectors, in order, whose parity sector is from first to
// last. It pads a short sector with zeros.
func (s *sectorReader) each(first, last int64, visit func(int64, []byte)) error {
	sectors := sectorsOf(s.size)
	if first == 0 && last == s.slots {
		return s.run(0, sectors, visit)
	}
	for base := first; base < sectors; base += s.slots {
		if err := s.run(base, min(base+last-first, sectors), visit); err != nil {
			return err
		}
	}
	return nil
}

func (s *sectorReader) run(from, to int64, visit func(int64, []byte)) error {
	for from < to {
		n := min(int64(len(s.buf)/Sector), to-from)
		b := s.buf[:n*Sector]
		have := min(int64(len(b)), s.size-from*Sector)
		if err := readAt(s.r, b[:have], from*Sector); err != nil {
			return err
		}
		clear(b[have:])
		for ; len(b) > 0; b = b[Sector:] {
			visit(from, b[:Sector])
			from++
		}
	}
	return nil
}

// ProtectRecord is what the PROTECT_HEAD block of a RAR 2.x record says.
type ProtectRecord struct {
	// Offset is where the block starts, after the signature of the archive.
	Offset int64
	// Parity and Sectors are the parity sectors and the protected ones.
	Parity  uint16
	Sectors uint32
	Mark    [8]byte
}

// RepairProtect repairs an archive of size bytes with its RAR 2.x record. The
// data of the record is the recordSize bytes of r. The archive starts at its
// signature, after any self-extracting module.
func RepairProtect(archive io.ReaderAt, size int64, p ProtectRecord, r io.ReaderAt, recordSize int64) ([]Patch, error) {
	if p.Parity == 0 {
		return nil, fmt.Errorf("%w: it has no parity sectors", ErrRecord)
	}
	if string(p.Mark[:]) != protectMark {
		return nil, fmt.Errorf("%w: its mark is wrong", ErrRecord)
	}
	protected := int64(p.Sectors) * Sector
	if protected > size {
		return nil, fmt.Errorf("%w: it protects more than the archive", ErrRecord)
	}
	if recordSize != RecordSize3(protected, int64(p.Parity)) {
		return nil, fmt.Errorf("%w: its size does not match its header", ErrRecord)
	}
	// RAR 2.50 and 2.90 count a last short sector, which runs into the block
	// itself. Zeros take the place of the block, as in the record of RAR 3.
	return repairSectors(archive, min(protected, p.Offset), int64(p.Parity), int64(p.Sectors), r)
}

// RepairService repairs an archive with its RAR 3.x record, which protects the
// size bytes before its header. The data of the record is the recordSize bytes
// of r, unpacked. The archive starts at its signature, after any
// self-extracting module.
func RepairService(archive io.ReaderAt, size int64, r io.ReaderAt, recordSize int64) ([]Patch, error) {
	if size <= 0 {
		return nil, fmt.Errorf("%w: it protects nothing", ErrRecord)
	}
	sectors := sectorsOf(size)
	parity := recordSize - sectors*tagSize
	if parity <= 0 || parity%Sector != 0 {
		return nil, fmt.Errorf("%w: its size does not match the archive", ErrRecord)
	}
	return repairSectors(archive, size, parity/Sector, sectors, r)
}

// repairSectors finds damaged sectors by their tags, and makes each again from
// its parity sector and the others with the same one. The errors come in the
// order of rars: too much damage, two damaged sectors with the same parity
// sector, and then a sector that does not have its tag after the repair.
func repairSectors(archive io.ReaderAt, size, parity, tagCount int64, record io.ReaderAt) ([]Patch, error) {
	s := &sectorReader{r: archive, size: size, slots: parity, buf: make([]byte, 4*bufferSize)}
	tags := io.NewSectionReader(record, 0, tagCount*tagSize)
	tagBuf := make([]byte, tagSize*len(s.buf)/Sector)

	type repair struct {
		sector int64
		want   uint16
		data   []byte
	}
	var damaged []*repair
	bySlot := make(map[int64]*repair)
	var count int64
	shared := false
	var failed error
	var have []byte
	err := s.each(0, parity, func(i int64, sector []byte) {
		if failed != nil || count > parity {
			return
		}
		if len(have) == 0 {
			have = tagBuf[:min(int64(len(tagBuf)), (tagCount-i)*tagSize)]
			if failed = readAt(tags, have, i*tagSize); failed != nil {
				return
			}
		}
		want := binary.LittleEndian.Uint16(have)
		have = have[tagSize:]
		if uint16(^crc32.ChecksumIEEE(sector)) == want {
			return
		}
		count++
		if shared = shared || bySlot[i%parity] != nil; !shared {
			d := &repair{sector: i, want: want}
			damaged = append(damaged, d)
			bySlot[i%parity] = d
		}
	})
	switch {
	case err != nil:
		return nil, err
	case failed != nil:
		return nil, failed
	case count > parity:
		return nil, fmt.Errorf("%w: more than %d damaged sectors", ErrDamage, parity)
	case shared:
		return nil, fmt.Errorf("%w: two damaged sectors with the same parity sector", ErrDamage)
	case count == 0:
		return nil, nil
	}

	for _, d := range damaged {
		d.data = make([]byte, Sector)
		if err := readAt(record, d.data, tagCount*tagSize+d.sector%parity*Sector); err != nil {
			return nil, err
		}
	}
	err = s.each(0, parity, func(i int64, sector []byte) {
		if d := bySlot[i%parity]; d != nil && d.sector != i {
			subtle.XORBytes(d.data, d.data, sector)
		}
	})
	if err != nil {
		return nil, err
	}
	patches := make([]Patch, len(damaged))
	for i, d := range damaged {
		if uint16(^crc32.ChecksumIEEE(d.data)) != d.want {
			return nil, fmt.Errorf("%w: sector %d", ErrChecksum, d.sector)
		}
		offset := d.sector * Sector
		patches[i] = Patch{Offset: offset, Data: d.data[:min(Sector, size-offset)]}
	}
	return patches, nil
}
