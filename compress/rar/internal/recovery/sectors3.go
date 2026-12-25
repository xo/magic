// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/rar15_40/write/recovery.rs and SectorParity of
// src/rar15_40.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package recovery

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/bits"
	"slices"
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

// ServiceExtra gives the extra field of the RR service header that comes before
// the data of a RAR 3.x record. It fails with ErrRecordSize if the field cannot
// hold the record.
func ServiceExtra(size, parity int64) ([]byte, error) {
	if parity > math.MaxUint32 {
		return nil, ErrRecordSize
	}
	extra := append(make([]byte, 0, 20), serviceMark...)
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

// SectorRecord is the recovery record of an archive of RAR 2.0 to 4.x. The
// archive starts at its signature, after any program that extracts it.
type SectorRecord struct {
	// Header is where the header of the record starts in the archive. The record
	// protects what is before it.
	Header int64
	// Sectors and Parity are the protected sectors and the parity sectors.
	Sectors, Parity int64
	// Data holds the tags and the parity sectors, unpacked. If the archive is
	// cut, parity sectors at its end can be missing.
	Data Volume
}

const protectMark = "Protect!"

// ParseProtect reads the header of a record of RAR 2.x. The header starts at an
// offset of the archive, and its data has dataSize bytes.
func ParseProtect(header []byte, offset, dataSize int64) (*SectorRecord, error) {
	if len(header) < protectHeadSize || string(header[18:26]) != protectMark {
		return nil, fmt.Errorf("%w: its mark is wrong", ErrRecord)
	}
	rec := &SectorRecord{
		Header:  offset,
		Parity:  int64(binary.LittleEndian.Uint16(header[12:])),
		Sectors: int64(binary.LittleEndian.Uint32(header[14:])),
	}
	if dataSize != rec.Sectors*tagSize+rec.Parity*Sector {
		return nil, fmt.Errorf("%w: its size does not match its header", ErrRecord)
	}
	return rec, nil
}

const serviceMark = "Protect+"

// ParseService reads the extra field of the RR service header of a record of RAR
// 3.x. The header starts at an offset of the archive, and its data has dataSize
// bytes once it is unpacked.
func ParseService(extra []byte, offset, dataSize int64) (*SectorRecord, error) {
	if len(extra) < 20 || string(extra[:8]) != serviceMark {
		return nil, fmt.Errorf("%w: its mark is wrong", ErrRecord)
	}
	parity, sectors := binary.LittleEndian.Uint32(extra[8:]), binary.LittleEndian.Uint64(extra[12:])
	if sectors > math.MaxInt64/Sector || dataSize != int64(sectors)*tagSize+int64(parity)*Sector {
		return nil, fmt.Errorf("%w: its size does not match its header", ErrRecord)
	}
	return &SectorRecord{Header: offset, Parity: int64(parity), Sectors: int64(sectors)}, nil
}

const (
	// maxSearched is the most sectors that a search for moved ones takes.
	maxSearched = 1 << 22
	// indexBits is the part of a key of the search that holds a sector.
	indexBits = 22
	// solveBatch is the sectors that Solve holds in memory at once.
	solveBatch = 8 << 20 / Sector
)

// Sectors is the sectors that a recovery record of RAR 2.0 to 4.x protects.
type Sectors struct {
	Pieces

	rec  *SectorRecord
	tags []byte
	// open tells that Size is not known yet, and holds the most that it can be.
	open bool
	// Short is another size that the protected bytes can have, or 0. The last
	// sector was made again, and it ends in zeros or fills up with them.
	Short  int64
	looked bool // Sectors that moved were looked for.
	padded [Sector]byte
}

// Locate looks for the sectors of the record in an archive of size bytes. If two
// sectors with the same parity sector are damaged, it looks for sectors that
// moved, because bytes went missing or came in between.
func (rec *SectorRecord) Locate(archive io.ReaderAt, size int64) (*Sectors, error) {
	// The tags are in the file, so they bound the memory.
	if rec.Sectors <= 0 || rec.Parity <= 0 || rec.Data.Size < rec.Sectors*tagSize || rec.Sectors*tagSize > math.MaxInt/8 {
		return nil, fmt.Errorf("%w: it is cut, or protects nothing", ErrRecord)
	}
	s := &Sectors{rec: rec, tags: make([]byte, rec.Sectors*tagSize)}
	if err := readAt(rec.Data.R, s.tags, 0); err != nil {
		return nil, err
	}
	s.Pieces = Pieces{
		// RAR 2.50 and 2.90 count a last short sector, which runs into the
		// header of the record. Zeros take its place, as in RAR 3.
		Size:    min(rec.Sectors*Sector, rec.Header),
		archive: archive, total: size, unit: Sector, at: make([]int64, rec.Sectors),
	}
	slots := make([]uint8, min(rec.Parity, rec.Sectors))
	crowded := false
	r := &sectorReader{r: archive, size: s.Size, slots: rec.Parity, buf: make([]byte, 4*bufferSize)}
	inside := min(sectorsOf(s.Size), rec.Sectors)
	visit := func(i int64, sector []byte) {
		if tagOf(sector) == s.tag(i) {
			s.at[i] = i * Sector
			return
		}
		s.at[i] = lost
		s.Damaged++
		slot := &slots[i%rec.Parity]
		crowded = crowded || *slot != 0
		*slot = 1
	}
	if err := r.run(0, inside, visit); err != nil {
		return nil, err
	}
	for i := inside; i < rec.Sectors; i++ {
		s.at[i] = lost
		s.Damaged++
		crowded = true
	}
	if crowded {
		if err := s.look(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// look looks for the sectors that moved.
func (s *Sectors) look() error {
	if s.looked = true; s.rec.Sectors > maxSearched {
		return nil
	}
	if err := s.search(); err != nil {
		return err
	}
	if err := s.anchor(); err != nil {
		return err
	}
	if err := s.settle(); err != nil {
		return err
	}
	if s.Moved > 0 {
		s.guess()
	}
	return nil
}

func tagOf(sector []byte) uint16 { return uint16(^crc32.ChecksumIEEE(sector)) }

func (s *Sectors) tag(i int64) uint16 { return binary.LittleEndian.Uint16(s.tags[i*tagSize:]) }

// holds tells whether the bytes at an offset can be a sector.
func (s *Sectors) holds(i, at int64) (bool, error) {
	if at < 0 || at+Sector > s.total {
		return false, nil
	}
	if err := readAt(s.archive, s.padded[:], at); err != nil {
		return false, err
	}
	return tagOf(s.padded[:]) == s.tag(i), nil
}

// search looks for a run of whole sectors at every offset. A tag has 16 bits, so
// one alone says little. A run of three or four is not chance.
func (s *Sectors) search() error {
	count := s.rec.Sectors
	run := int64(3)
	if count > 1<<12 {
		run = 4
	}
	if count < run {
		return nil
	}
	mask := ^uint64(0) >> (64 - 16*run)
	// The top bits of a key are a hash of the tags, and the rest is the sector.
	hash := func(tags uint64) uint64 { return tags * 0x9e3779b97f4a7c15 &^ (1<<indexBits - 1) }
	keys := make([]uint64, 0, count)
	likely := make([]uint64, 1<<20/64)
	var tags uint64
	for i := range count {
		tags = (tags<<16 | uint64(s.tag(i))) & mask
		if first := i + 1 - run; first >= 0 {
			key := hash(tags)
			keys = append(keys, key|uint64(first))
			likely[key>>50] |= 1 << (key >> 44 & 63)
		}
	}
	slices.Sort(keys)

	// The state of a sector less that of its first byte, once that goes out.
	var out [256]uint32
	table := crc32.IEEETable
	zeros := func(state uint32) uint32 {
		for range Sector {
			state = table[byte(state)] ^ state>>8
		}
		return state
	}
	for b := range out {
		out[b] = zeros(table[b])
	}
	start := zeros(^uint32(0))
	// The tags of the sectors that end at each offset, modulo a sector.
	var ends [Sector]uint64
	buf := make([]byte, Sector+bufferSize)
	var state uint32
	for at := int64(0); at < s.total; at += bufferSize {
		copy(buf, buf[bufferSize:])
		in := buf[Sector:][:min(bufferSize, s.total-at)]
		if err := readAt(s.archive, in, at); err != nil {
			return err
		}
		for i, b := range in {
			state = table[byte(state)^b] ^ state>>8 ^ out[buf[i]]
			end := at + int64(i) + 1
			tags := (ends[end%Sector]<<16 | uint64(uint16(state^start))) & mask
			ends[end%Sector] = tags
			key := hash(tags)
			if likely[key>>50]>>(key>>44&63)&1 == 0 || end < run*Sector {
				continue
			}
			for n, _ := slices.BinarySearch(keys, key); n < len(keys) && keys[n]&^(1<<indexBits-1) == key; n++ {
				first := int64(keys[n] & (1<<indexBits - 1))
				if s.at[first] != lost && s.at[first+run-1] != lost {
					continue
				}
				for j := range run {
					if uint16(tags>>(16*(run-1-j))) != s.tag(first+j) {
						break
					}
					s.place(first+j, end-(run-j)*Sector)
				}
				// Sectors that are the same have many places. One is enough.
				break
			}
		}
	}
	// Between sectors that moved, the bytes at the old place of a sector can have
	// its tag by chance.
	for i := int64(1); i < count-1; i++ {
		at := s.at[i-1] + Sector
		if s.at[i] != i*Sector || s.at[i-1] < 0 || at == s.at[i] || s.at[i+1] != at+Sector {
			continue
		}
		ok, err := s.holds(i, at)
		if err != nil {
			return err
		}
		if ok {
			s.at[i] = lost
			s.Damaged++
			s.place(i, at)
		}
	}
	// The neighbors of a sector can be too few for a run.
	for i := int64(1); i < count; i++ {
		if err := s.extend(i, i-1, Sector); err != nil {
			return err
		}
	}
	for i := count - 2; i >= 0; i-- {
		if err := s.extend(i, i+1, -Sector); err != nil {
			return err
		}
	}
	return nil
}

// extend looks for a sector next to its neighbor.
func (s *Sectors) extend(i, neighbor, step int64) error {
	if s.at[i] != lost || s.at[neighbor] == lost {
		return nil
	}
	ok, err := s.holds(i, s.at[neighbor]+step)
	if ok {
		s.place(i, s.at[neighbor]+step)
	}
	return err
}

// anchor looks for the last sectors before the header of the record, if a search
// found none of them because they are too few for a run. The last sector can be
// short, so there are 512 places for them.
func (s *Sectors) anchor() error {
	last := s.rec.Sectors - 1
	if last < 1 || s.at[last] != lost || s.at[last-1] != lost {
		return nil
	}
	first := max(last-2, 0)
	var alone []int64 // The sizes of the last sector with which it alone is good.
	for short := int64(1); short <= Sector; short++ {
		var good []int64
		for i := first; i <= last; i++ {
			at, n := s.before(i, short), int64(Sector)
			if i == last {
				n = short
			}
			if at < 0 || at+n > s.total {
				continue
			}
			clear(s.padded[n:])
			if err := readAt(s.archive, s.padded[:n], at); err != nil {
				return err
			}
			if tagOf(s.padded[:]) == s.tag(i) {
				good = append(good, i)
			}
		}
		if len(good) > 1 { // One tag can be chance.
			for _, i := range good {
				s.place(i, s.before(i, short))
			}
			return nil
		}
		if len(good) == 1 && good[0] == last {
			alone = append(alone, short)
		}
	}
	for _, short := range alone {
		ok, err := s.fits(last-1, s.before(last-1, short))
		if err != nil {
			return err
		}
		if ok {
			s.place(last, s.before(last, short))
			return nil
		}
	}
	return nil
}

// before gives where a sector is, going by the header of the record, if the last
// sector has some size.
func (s *Sectors) before(i, short int64) int64 {
	return s.rec.Header - short - (s.rec.Sectors-1-i)*Sector
}

// fits tells whether a sector is good that starts after the one before it, and
// ends where a sector at the offset high does. The parity gives what is missing.
func (s *Sectors) fits(i, high int64) (bool, error) {
	parity := s.rec.Parity
	place := s.rec.Sectors*tagSize + i%parity*Sector
	if parity == 1 || i < 1 || s.at[i-1] < 0 || high < 0 || place+Sector > s.rec.Data.Size {
		return false, nil
	}
	low := s.at[i-1] + Sector
	other, b := make([]byte, Sector), make([]byte, Sector)
	if err := readAt(s.rec.Data.R, other, place); err != nil {
		return false, err
	}
	// Only the last sector is after this one, and it has another parity sector.
	for j := i % parity; j < i; j += parity {
		at := s.raw(j)
		if at+Sector > s.total {
			return false, nil
		}
		if err := readAt(s.archive, b, at); err != nil {
			return false, err
		}
		subtle.XORBytes(other, other, b)
	}
	ways := make([][]byte, 0, 2)
	for _, at := range []int64{low, high} {
		if at+Sector > s.total {
			return false, nil
		}
		b := make([]byte, Sector)
		if err := readAt(s.archive, b, at); err != nil {
			return false, err
		}
		ways = append(ways, b)
	}
	return tagOf(join(ways, other, low-high)) == s.tag(i), nil
}

// settle finds where the protected bytes ended before some moved. The header of
// the record moved with the last sectors.
func (s *Sectors) settle() error {
	last := s.rec.Sectors - 1
	i := last
	for i >= 0 && s.at[i] == lost {
		i--
	}
	if i < 0 || s.Moved == 0 {
		return nil
	}
	size := s.rec.Header - s.at[i] + i*Sector
	if size <= last*Sector {
		// Bytes are missing after the last sector that is there too, so nothing
		// tells how much of the last one is protected.
		s.Size, s.open = s.rec.Sectors*Sector, true
		return nil
	}
	s.Size = min(size, s.rec.Sectors*Sector)
	at, n := s.at[i]+(last-i)*Sector, s.Size-last*Sector
	if s.at[last] != lost || at+n > s.total {
		return nil
	}
	clear(s.padded[n:])
	if err := readAt(s.archive, s.padded[:n], at); err != nil {
		return err
	}
	if tagOf(s.padded[:]) == s.tag(last) {
		s.place(last, at)
	}
	return nil
}

// End gives the offset of the first byte after the protected ones.
func (s *Sectors) End() int64 {
	if s.Moved == 0 {
		return min(s.Size, s.rec.Header)
	}
	return min(s.Pieces.End(), s.rec.Header)
}

// Solve makes each sector that is not there, if every other sector with the same
// parity sector is. If two are not, it can still tell them apart when the damage
// of one ends before that of the other starts, as rar does, or when bytes went
// missing in one and the other is damaged in another place. The parity sector
// can be the damaged one of the two. The function create
// gives the storage for them, of some size. Solve leaves the others, so look at
// Missing.
func (s *Sectors) Solve(create func(size int64) (Storage, error)) error {
	size := s.Size
	if err := s.solve(create); err != nil || s.Missing() == 0 || s.looked {
		return err
	}
	// Each parity sector had one sector to make, but one of the parity sectors is
	// damaged too. The sectors that moved leave less to make.
	s.Size, s.Short, s.Solved, s.slots = size, 0, 0, nil
	if err := s.look(); err != nil {
		return err
	}
	return s.solve(create)
}

func (s *Sectors) solve(create func(size int64) (Storage, error)) error {
	if s.Missing() == 0 {
		return nil
	}
	parity := s.rec.Parity
	// The sectors to make with each parity sector.
	type group struct {
		first, second int64
		n             int
	}
	groups := make(map[int64]group)
	for i, at := range s.at {
		if at >= 0 {
			continue
		}
		g := groups[int64(i)%parity]
		if g.n++; g.n == 1 {
			g.first = int64(i)
		} else {
			g.second = int64(i)
		}
		groups[int64(i)%parity] = g
	}
	order := make([]int64, 0, len(groups))
	room := int64(0)
	for slot, g := range groups {
		if g.n <= 2 && s.rec.Sectors*tagSize+(slot+1)*Sector <= s.rec.Data.Size {
			order = append(order, slot)
			room += int64(g.n) * Sector
		}
	}
	if len(order) == 0 {
		return nil
	}
	slices.Sort(order)
	made, err := create(room)
	if err != nil {
		return err
	}
	s.made, s.slots = made, make(map[int64]int64, len(order))
	var place int64
	keep := func(i int64, b []byte) error {
		if _, err := made.WriteAt(b, place); err != nil {
			return err //nolint:wrapcheck // the error of the storage, as it is
		}
		if i == s.rec.Sectors-1 {
			s.trim(i*Sector + int64(len(bytes.TrimRight(b, "\x00"))))
		}
		s.slots[i] = place
		s.Solved++
		place += Sector
		return nil
	}
	for batch := range slices.Chunk(order, solveBatch) {
		data, err := s.sum(batch)
		if err != nil {
			return err
		}
		for n, slot := range batch {
			g, b := groups[slot], data[n*Sector:][:Sector]
			if g.n == 1 {
				if tagOf(b) != s.tag(g.first) {
					if b, err = s.mend(g.first, b); err != nil {
						return err
					}
				}
				if b != nil {
					if err := keep(g.first, b); err != nil {
						return err
					}
				}
				continue
			}
			first, second, err := s.split(g.first, g.second, b)
			if err != nil {
				return err
			}
			if first == nil {
				continue
			}
			if err := keep(g.first, first); err != nil {
				return err
			}
			if err := keep(g.second, second); err != nil {
				return err
			}
		}
	}
	return nil
}

// damaged reads a sector that is not good, with zeros after the protected bytes.
// If bytes went missing inside it, its start goes with the sector before it and
// its end with the one after it, so there are two ways to read it.
func (s *Sectors) damaged(i int64) ([][]byte, error) {
	places := []int64{s.raw(i)}
	if i+1 < s.rec.Sectors && s.at[i+1] >= 0 && s.at[i+1]-Sector != places[0] {
		places = append(places, s.at[i+1]-Sector)
	}
	ways := make([][]byte, 0, len(places))
	for _, at := range places {
		b := make([]byte, Sector)
		if have := min(Sector, s.Size-i*Sector, s.total-at); have > 0 && at >= 0 {
			if err := readAt(s.archive, b[:have], at); err != nil {
				return nil, err
			}
		}
		ways = append(ways, b)
	}
	return ways, nil
}

// split takes two damaged sectors apart by their sum. The bytes where the sum is
// wrong must be in two runs with a gap between them, one of each sector. The
// tags tell which is which. There are few ways to try, so a tag of 16 bits is
// enough. It gives nil if none fits.
func (s *Sectors) split(i, j int64, sum []byte) (first, second []byte, err error) {
	firsts, err := s.damaged(i)
	if err != nil {
		return nil, nil, err
	}
	seconds, err := s.damaged(j)
	if err != nil {
		return nil, nil, err
	}
	wrong := make([]byte, Sector)
	for _, first := range firsts {
		for _, second := range seconds {
			subtle.XORBytes(wrong, first, second)
			subtle.XORBytes(wrong, wrong, sum)
			a, b := bytes.Clone(first), bytes.Clone(second)
			if apart(a, b, wrong, func() bool { return tagOf(a) == s.tag(i) && tagOf(b) == s.tag(j) }) {
				return a, b, nil
			}
		}
	}
	if first, second = s.seam(i, j, firsts, seconds, sum); first == nil {
		second, first = s.seam(j, i, seconds, firsts, sum)
	}
	return first, second, nil
}

// seam makes two sectors from their sum if bytes went missing inside the first
// one, or came in there, and the second one is damaged in another place. It gives
// nil if the tags do not fit.
func (s *Sectors) seam(i, j int64, firsts, seconds [][]byte, sum []byte) (first, second []byte) {
	if len(firsts) != 2 {
		return nil, nil
	}
	other, b := make([]byte, Sector), make([]byte, Sector)
	for _, way := range seconds {
		subtle.XORBytes(other, way, sum)
		a := join(firsts, other, s.gap(i))
		subtle.XORBytes(b, a, sum)
		if tagOf(a) == s.tag(i) && tagOf(b) == s.tag(j) {
			return a, b
		}
	}
	return nil, nil
}

// gap gives how many bytes went missing inside a sector whose neighbors are not.
func (s *Sectors) gap(i int64) int64 { return s.raw(i) - (s.at[i+1] - Sector) }

// join makes a sector that bytes went missing from, or came in to. ways are the
// two ways to read it: its start is good in the first one, and its end in the
// second one. The bytes that are missing between them come from other, which is
// the sector with some damage. The best cut has the fewest bytes that differ from
// other.
func join(ways [][]byte, other []byte, gap int64) []byte {
	low, high := ways[0], ways[1]
	missing := int(min(max(gap, 0), Sector))
	differ := 0
	for at := missing; at < Sector; at++ {
		if high[at] != other[at] {
			differ++
		}
	}
	cut, fewest := 0, differ
	for at := 0; at+missing < Sector; at++ {
		if low[at] != other[at] {
			differ++
		}
		if high[at+missing] != other[at+missing] {
			differ--
		}
		if differ < fewest {
			cut, fewest = at+1, differ
		}
	}
	b := bytes.Clone(other)
	copy(b[:cut], low)
	copy(b[cut+missing:], high[cut+missing:])
	return b
}

// mend makes a sector whose parity sector or tag is damaged too, from what the
// parity gives. It gives nil if it cannot.
func (s *Sectors) mend(i int64, sum []byte) ([]byte, error) {
	ways, err := s.damaged(i)
	if err != nil {
		return nil, err
	}
	if len(ways) == 2 {
		if b := join(ways, sum, s.gap(i)); tagOf(b) == s.tag(i) {
			return b, nil
		}
	}
	wrong, parity := make([]byte, Sector), make([]byte, Sector)
	for _, b := range ways {
		if bytes.Equal(b, sum) {
			return b, nil // The tag alone is damaged.
		}
		subtle.XORBytes(wrong, b, sum)
		if apart(b, parity, wrong, func() bool { return tagOf(b) == s.tag(i) }) {
			return b, nil
		}
	}
	return nil, nil
}

// apart corrects two sectors. One is wrong before the widest gap between bytes
// that are wrong, and the other after it.
func apart(first, second, wrong []byte, good func() bool) bool {
	last, cut, widest := -1, 0, 0
	for at, b := range wrong {
		if b == 0 {
			continue
		}
		if gap := at - last - 1; last >= 0 && gap > widest {
			cut, widest = at, gap
		}
		last = at
	}
	if widest == 0 {
		return false
	}
	change := func(low, high []byte) {
		subtle.XORBytes(low[:cut], low[:cut], wrong[:cut])
		subtle.XORBytes(high[cut:], high[cut:], wrong[cut:])
	}
	if change(first, second); good() {
		return true
	}
	change(first, second)
	change(second, first)
	return good()
}

// trim sets the size by the end of the last sector, which zeros fill. If data
// goes past the header of the record, bytes went missing before it.
func (s *Sectors) trim(end int64) {
	if s.open || end > s.Size {
		s.Size, s.open = end, false
	} else if end < s.Size {
		s.Short = end
	}
}

// sum adds each of some parity sectors to every sector that is there and has it.
func (s *Sectors) sum(slots []int64) ([]byte, error) {
	first, width := slots[0], slots[len(slots)-1]-slots[0]+1
	data := make([]byte, len(slots)*Sector)
	for n, slot := range slots {
		if err := readAt(s.rec.Data.R, data[n*Sector:][:Sector], s.rec.Sectors*tagSize+slot*Sector); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, 4*bufferSize)
	for base := first; base < s.rec.Sectors; base += s.rec.Parity {
		end := min(base+width, s.rec.Sectors)
		n := 0
		for i := base; i < end; {
			// Read the sectors that are next to each other at once.
			at, count := s.at[i], int64(1)
			for i+count < end && count < int64(len(buf)/Sector) && at >= 0 && s.at[i+count] == at+count*Sector {
				count++
			}
			if at >= 0 {
				b := buf[:count*Sector]
				have := min(int64(len(b)), s.Size-i*Sector)
				clear(b[have:])
				if err := readAt(s.archive, b[:have], at); err != nil {
					return nil, err
				}
				for j := range count {
					for n < len(slots) && slots[n]-first < i+j-base {
						n++
					}
					if n < len(slots) && slots[n]-first == i+j-base {
						subtle.XORBytes(data[n*Sector:][:Sector], data[n*Sector:][:Sector], b[j*Sector:][:Sector])
					}
				}
			}
			i += count
		}
	}
	return data, nil
}
