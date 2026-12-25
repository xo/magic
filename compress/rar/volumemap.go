// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates src/volume_map.rs, and parts of src/rar15_40.rs and
// src/rar50.rs, of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	// minHeader is the size of the smallest header.
	minHeader = 7
	// headerPrefix is enough of a header to find its length.
	headerPrefix = 18
	// cryptPrefix is enough of an encrypted header to decrypt its first block.
	cryptPrefix = 32
	// headerAhead is how many bytes a map keeps after the start of the next
	// header, so that a header in two pieces needs no second offer.
	headerAhead = 4096
	// maxHeaderVint is the most bytes that the size of a header takes in RAR 5.
	maxHeaderVint = 3
)

// VolumeMap tells where the bytes of an archive in volumes belong, while the
// volumes arrive in any order, for example from a network. A program can then
// write each piece of a file to its place, and never needs a whole volume.
//
// A map takes only files that are stored, because only their packed data has a
// place of its own. The files can be encrypted, except in RAR 1.5 and 2.0. A
// map does not take a solid archive, an archive of RAR 1.3, or a volume that
// starts with a program.
//
// Call AddVolume for each volume, and Offer for each piece. Place tells what the
// bytes of a piece are, and Files lists the files. A map keeps only the bytes
// of headers that are not whole yet. Its methods are safe for concurrent use.
type VolumeMap struct {
	mu      sync.Mutex
	r       *Reader // It holds the options and the keys.
	volumes []*mapVolume
	order   []int // The volumes with a position, in that order.
	err     *MapError
}

// VolumeRange is a run of bytes of one volume.
type VolumeRange struct {
	// Volume is the number that AddVolume gave.
	Volume       int
	Offset, Size int64
}

// MappedID names a file or a service of a VolumeMap. It holds the volume of its
// first part, and where the header of that part starts. It does not change.
type MappedID struct {
	Volume int
	Offset int64
}

// SegmentKind tells what the bytes of a Segment are.
type SegmentKind uint8

// The kinds of segment.
const (
	SegmentUnknown SegmentKind = iota // The map needs more headers to tell.
	SegmentHeader                     // Headers, or bytes after the end of the archive.
	SegmentFile                       // The packed data of a file.
	SegmentService                    // The data of a service, such as a recovery record.
)

// Segment is a run of bytes of a volume that belong together.
type Segment struct {
	Kind SegmentKind
	// Offset and Size tell where the bytes are in the volume.
	Offset, Size int64

	// ID names the file or the service, and DataOffset is where the bytes
	// belong in its packed data.
	ID         MappedID
	DataOffset int64
	// Service is the name of the service, such as RR for a recovery record. The
	// recovery record of RAR 2.0 has no name.
	Service string
}

// MappedVolume describes one volume of a VolumeMap.
type MappedVolume struct {
	// Position is the place of the volume in the set. The first one is 0. It is
	// -1 until the headers or the name tell it.
	Position int64
	// Size is the size of the volume, or -1 until its end header is known.
	Size int64
	// Last tells that no volume follows. RAR 1.5 and 2.0 do not record it.
	Last bool
}

// MappedFile is a file of a VolumeMap.
type MappedFile struct {
	// FileHeader has the checksums only when Complete is true. PackedSize
	// counts the parts that are known.
	FileHeader

	ID MappedID
	// Parts holds the known parts, in their order.
	Parts []MappedPart
	// Complete tells that all parts are known. Their data can still be missing.
	Complete bool

	file *File
}

// MappedPart is the packed data of a file in one volume.
type MappedPart struct {
	VolumeRange
	// DataOffset is where the part starts in the packed data of the file.
	DataOffset int64
	// CRC32 is the checksum of the packed data of this part. A file in several
	// volumes has one for each part but the last.
	CRC32    uint32
	HasCRC32 bool
}

// MapError is a fault that a VolumeMap found in a volume.
type MapError struct {
	// Volume is the number that AddVolume gave.
	Volume int
	// Offset is where the header with the fault starts.
	Offset int64
	// Final tells that the map takes no more bytes. Without it, only this
	// volume waits. A header that is damaged can be offered again, and
	// SetPassword gives a password that is missing or wrong.
	Final bool
	// Err wraps one of the errors of this package.
	Err error
}

func (e *MapError) Error() string {
	return fmt.Sprintf("%v (in volume %d, at offset %d)", e.Err, e.Volume, e.Offset)
}

func (e *MapError) Unwrap() error { return e.Err }

// mapVolume is what a map knows of one volume.
type mapVolume struct {
	name string // The name of the file, or an empty string.
	size int64  // The size that the caller gave, or 0.

	// fresh holds the bytes of the current offer, and held those of earlier
	// ones that the next header can need. fresh wins over held.
	fresh heldRun
	held  []heldRun

	family  Format // RAR15, RAR50, or 0 until the signature is read.
	flags   uint16 // The flags of the main header of RAR 1.5 to 4.
	hasMain bool
	ended   bool
	last    bool
	next    int64 // Where the next header starts.
	blocks  []mapBlock

	// seenNext and seenBlocks are next and len(blocks) when the changes were
	// told last.
	seenNext   int64
	seenBlocks int

	// fault tells why the header at next cannot be read, or is nil. damaged is
	// the size of that header if its bytes are bad, or 0.
	fault   error
	damaged int64

	encrypted bool     // The headers after this point are encrypted.
	crypt     *block50 // The encryption header of RAR 5.
	keys      *keys50

	recorded int64 // The position that the headers give, or -1.
	position int64
}

// heldRun is a run of bytes at an offset of a volume.
type heldRun struct {
	off int64
	b   []byte
}

func (r *heldRun) end() int64 { return r.off + int64(len(r.b)) }

// mapBlock is a header and the data after it.
type mapBlock struct {
	kind             SegmentKind
	start, data, end int64
	name             string
	file             mapPart // For a file.

	// at is where the data of a file belongs, and told is what the caller knows
	// of that.
	at, told mapPlace
}

// mapPlace is a place in the packed data of a file, if known is true.
type mapPlace struct {
	known bool
	id    MappedID
	off   int64
}

// mapPart is the header of a part of a file: a *file15 or a *file50.
type mapPart interface {
	splitBefore() bool
	splitAfter() bool
}

// NewVolumeMap makes a map without volumes. The options can be nil.
func NewVolumeMap(opts *ReaderOptions) *VolumeMap {
	m := &VolumeMap{r: new(Reader)}
	if opts != nil {
		m.r.opts = *opts
	}
	return m
}

// AddVolume adds a volume, and gives its number for the other methods. The first
// one is 0. The volumes can come in any order.
//
// The name is the name of its file, or an empty string. RAR 1.5 to 4 can need it
// to put the volumes in order. The size is the size of the volume in bytes, or 0
// if it is not known.
func (m *VolumeMap) AddVolume(name string, size int64) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.volumes = append(m.volumes, &mapVolume{name: name, size: size, recorded: -1, position: -1})
	return len(m.volumes) - 1
}

// Offer gives the map the bytes of a volume at an offset. The map reads the
// headers in them, and does not keep b. It passes over bytes that it does not
// need, and Needed tells which ones it does.
//
// Offer gives the ranges, in any volume, whose place is known now or is another
// one than before. The place of a range changes if the name of a volume of RAR
// 1.5 to 4 gave the wrong position. The error is a *MapError of this volume, or
// the final one of the map. The ranges count also with an error.
func (m *VolumeMap) Offer(volume int, off int64, b []byte) ([]VolumeRange, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.volumes[volume]
	if off < 0 {
		return nil, fault(ErrFormat, "the offset is negative")
	}
	if m.err == nil && !v.ended {
		b = b[:min(int64(len(b)), math.MaxInt64-off)]
		if skip := min(max(v.next-off, 0), int64(len(b))); skip > 0 {
			off, b = off+skip, b[skip:]
		}
		v.fresh = heldRun{off: off, b: b}
		m.progress(volume)
	}
	return m.changes(), m.fault(volume)
}

// SetPassword gives the map a password, and reads the headers that wait for one.
// It gives the ranges whose place changed, as Offer does, and the error of Err.
func (m *VolumeMap) SetPassword(password string) ([]VolumeRange, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// The files that Files gave keep the reader with the old password.
	opts := m.r.opts
	opts.Password = password
	m.r = &Reader{opts: opts}
	for i, v := range m.volumes {
		if m.err == nil && v.encrypted && !v.ended {
			v.fault, v.damaged, v.keys = nil, 0, nil
			m.progress(i)
		}
	}
	return m.changes(), m.firstFault()
}

// Err gives the final error of the map, or else the error of the first volume
// that has one. It is a *MapError or nil.
func (m *VolumeMap) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.firstFault()
}

func (m *VolumeMap) firstFault() error {
	for i := range m.volumes {
		if err := m.fault(i); err != nil {
			return err
		}
	}
	return nil
}

// fault gives the final error, or the one of a volume.
func (m *VolumeMap) fault(volume int) error {
	if m.err != nil {
		return m.err
	}
	if v := m.volumes[volume]; v.fault != nil {
		return &MapError{Volume: volume, Offset: v.next, Err: v.fault}
	}
	return nil
}

// Volume describes a volume.
func (m *VolumeMap) Volume(volume int) MappedVolume {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.volumes[volume]
	info := MappedVolume{Position: v.position, Size: -1, Last: v.last}
	if v.ended {
		info.Size = v.next
	}
	return info
}

// Needed gives the ranges that the map needs before it can place more bytes. If
// a volume has no end header, as in RAR 1.5 and 2.0, and its size is not known,
// Needed asks for bytes after its end.
func (m *VolumeMap) Needed() []VolumeRange {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil
	}
	var needed []VolumeRange
	for i, v := range m.volumes {
		if v.ended || v.fault != nil {
			continue
		}
		pos, end := m.window(v)
		if v.size > 0 {
			end = min(end, v.size)
		}
		for _, r := range v.held {
			if r.off >= end {
				break
			}
			if r.off > pos {
				needed = append(needed, VolumeRange{Volume: i, Offset: pos, Size: r.off - pos})
			}
			pos = max(pos, r.end())
		}
		if pos < end {
			needed = append(needed, VolumeRange{Volume: i, Offset: pos, Size: end - pos})
		}
	}
	return needed
}

// Place tells where size bytes of a volume at an offset belong. The segments are
// in order and cover all of the bytes. Place does not need the bytes, so it also
// tells what a program does not have to fetch.
func (m *VolumeMap) Place(volume int, off, size int64) []Segment {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.volumes[volume]
	var segments []Segment
	for end := off + min(size, math.MaxInt64-max(off, 0)); off < end; {
		s := v.segment(volume, off)
		s.Size = min(s.Size, end-off)
		off += s.Size
		if n := len(segments); n > 0 && segments[n-1].Kind == s.Kind && (s.Kind == SegmentHeader || s.Kind == SegmentUnknown) {
			segments[n-1].Size += s.Size
			continue
		}
		segments = append(segments, s)
	}
	return segments
}

// segment gives the segment from off to the end of its kind.
func (v *mapVolume) segment(volume int, off int64) Segment {
	s := Segment{Kind: SegmentHeader, Offset: off}
	if off >= v.next {
		s.Size = math.MaxInt64 - off
		if !v.ended {
			s.Kind = SegmentUnknown
		}
		return s
	}
	i, _ := slices.BinarySearchFunc(v.blocks, off, func(b mapBlock, off int64) int {
		if b.end <= off {
			return -1
		}
		return 1
	})
	if i == len(v.blocks) || off < v.blocks[i].start {
		// The signature and the main header are before the first block.
		s.Size = v.next - off
		if i < len(v.blocks) {
			s.Size = v.blocks[i].start - off
		}
		return s
	}
	b := &v.blocks[i]
	if off < b.data {
		s.Size = b.data - off
		return s
	}
	s.Size = b.end - off
	s.Kind = b.kind
	switch {
	case b.kind == SegmentService:
		s.ID = MappedID{Volume: volume, Offset: b.start}
		s.DataOffset, s.Service = off-b.data, b.name
	case b.kind == SegmentFile && b.at.known:
		s.ID, s.DataOffset = b.at.id, b.at.off+off-b.data
	case b.kind == SegmentFile:
		s.Kind = SegmentUnknown
	}
	return s
}

// Files lists the files with a known part, in the order of the set. The files of
// volumes without a position are at the end.
func (m *VolumeMap) Files() []*MappedFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	order := slices.Clone(m.order)
	for i, v := range m.volumes {
		if v.position < 0 {
			order = append(order, i)
		}
	}
	var files []*MappedFile
	byID := make(map[MappedID]*MappedFile)
	for _, i := range order {
		for j := range m.volumes[i].blocks {
			b := &m.volumes[i].blocks[j]
			if b.kind != SegmentFile || !b.at.known {
				continue
			}
			f := byID[b.at.id]
			if f == nil {
				f = &MappedFile{ID: b.at.id}
				byID[f.ID] = f
				files = append(files, f)
			}
			f.add(m.r, b, i)
		}
	}
	for _, f := range files {
		f.finish()
	}
	return files
}

// add adds the part of a file that b holds.
func (f *MappedFile) add(r *Reader, b *mapBlock, volume int) {
	var part *File
	var join func() error
	p := MappedPart{VolumeRange: VolumeRange{Volume: volume, Offset: b.data, Size: b.end - b.data}, DataOffset: b.at.off}
	after := b.file.splitAfter()
	switch h := b.file.(type) {
	case *file15:
		part = r.file15(nil, h)
		join = func() error { return f.file.coder.(*coder15).join(f.file, h) } //nolint:forcetypeassert // a map has one family
		if after {
			p.CRC32, p.HasCRC32 = h.crc, true
		}
	case *file50:
		part = r.file50(nil, h)
		join = func() error { return f.file.coder.(*coder50).join(f.file, h) } //nolint:forcetypeassert // a map has one family
		if after && h.hasCRC() && !h.usesMAC() {
			p.CRC32, p.HasCRC32 = h.crc, true
		}
	}
	if f.file == nil {
		f.file, part.r, part.parts = part, r, nil
	} else {
		if err := join(); err != nil && f.file.err == nil {
			f.file.err = err
		}
		f.file.PackedSize += p.Size
	}
	f.Parts = append(f.Parts, p)
	f.Complete = !after
}

// finish makes the header of the file after its last known part.
func (f *MappedFile) finish() {
	if !f.Complete {
		f.file.CRC32, f.file.HasCRC32, f.file.BLAKE2sp = 0, false, nil
		if f.file.err == nil {
			f.file.err = fault(ErrVolume, "a part of the file is not known")
		}
	}
	f.FileHeader = f.file.FileHeader
}

// Open opens the file for reading, as File.Open does. The packed data comes from
// r, where each byte is at the DataOffset that Place gives for it. Open decrypts
// the data with the password of the map, and the reader checks the checksum. The
// packed data of a file that is not encrypted is the file itself.
//
// Open gives ErrVolume if Complete is false.
func (f *MappedFile) Open(r io.ReaderAt) (io.ReadCloser, error) {
	file := *f.file
	for _, p := range f.Parts {
		file.parts = append(file.parts, part{r: r, off: p.DataOffset, size: p.Size})
	}
	return file.Open()
}

// progress reads the headers that the bytes of a volume complete, and drops the
// bytes that no later header needs.
func (m *VolumeMap) progress(volume int) {
	v := m.volumes[volume]
	m.advance(volume)
	if m.err == nil && v.size > 0 && v.next > v.size {
		m.stop(volume, fault(ErrFormat, "the headers go past the end of the volume"))
	}
	if v.next != v.seenNext {
		m.reorder()
		m.resolve()
	}
	if m.err != nil {
		for _, v := range m.volumes {
			v.held, v.fresh = nil, heldRun{}
		}
		return
	}
	from, to := m.window(v)
	if !v.ended {
		to = max(to, from+headerAhead)
	}
	v.keep(from, to)
}

func (m *VolumeMap) stop(volume int, err error) {
	if m.err == nil {
		m.err = &MapError{Volume: volume, Offset: m.volumes[volume].next, Final: true, Err: err}
	}
}

// changes gives the ranges whose place changed since the last call.
func (m *VolumeMap) changes() []VolumeRange {
	var changed []VolumeRange
	for i, v := range m.volumes {
		add := func(from, to int64) {
			if from < to {
				changed = append(changed, VolumeRange{Volume: i, Offset: from, Size: to - from})
			}
		}
		for j := range v.blocks[:v.seenBlocks] {
			if b := &v.blocks[j]; b.at != b.told {
				add(b.data, b.end)
				b.told = b.at
			}
		}
		pos := v.seenNext
		for j := range v.blocks[v.seenBlocks:] {
			b := &v.blocks[v.seenBlocks+j]
			if b.kind == SegmentFile && !b.at.known && b.data < b.end {
				add(pos, b.data)
				pos = b.end
			}
			b.told = b.at
		}
		add(pos, v.next)
		v.seenNext, v.seenBlocks = v.next, len(v.blocks)
	}
	return changed
}

// advance reads each header of a volume that is whole.
func (m *VolumeMap) advance(volume int) {
	v := m.volumes[volume]
	for m.err == nil && !v.ended {
		if v.family == 0 {
			if err := m.readSignature(v); err != nil {
				m.stop(volume, err)
			}
			if v.family == 0 {
				return
			}
			continue
		}
		size, state, err := m.headerSize(v)
		switch state {
		case sizeLocked:
			v.fault = err
			return
		case sizeShort:
			return
		case sizeBad:
			v.setDamaged(minHeader)
			return
		}
		head := v.peek(v.next, size)
		if int64(len(head)) < size {
			return
		}
		if v.family == RAR50 {
			err = m.read50(v, head)
		} else {
			err = m.read15(v, head)
		}
		if errors.Is(err, errDamaged) {
			v.setDamaged(size)
			return
		}
		if err != nil {
			m.stop(volume, err)
			return
		}
		v.fault, v.damaged = nil, 0
	}
}

// errDamaged reports a header whose checksum does not match.
var errDamaged = errors.New("rar: damaged header")

func (v *mapVolume) setDamaged(size int64) {
	v.damaged = size
	v.fault = errSum15
	if v.encrypted && v.family == RAR15 && len(v.blocks) == 0 {
		// RAR 3 has no check of the password.
		v.fault = ErrWrongPassword
	}
}

// readSignature sets the family of a volume when its first bytes are there.
func (m *VolumeMap) readSignature(v *mapVolume) error {
	b := string(v.peek(0, int64(len(sig50))))
	if len(b) < len(sig50) {
		return nil
	}
	family, next := RAR50, len(sig50)
	switch {
	case b == sig50:
	case strings.HasPrefix(b, sig15):
		family, next = RAR15, len(sig15)
	case strings.HasPrefix(b, sig13):
		return fault(ErrUnsupported, "a volume of RAR 1.3 has no map")
	default:
		return fault(ErrFormat, "the signature is missing")
	}
	for _, other := range m.volumes {
		if other.family != 0 && other.family != family {
			return fault(ErrVolume, "the volumes have different formats")
		}
	}
	v.family, v.next = family, int64(next)
	return nil
}

// sizeState tells what is known of the size of a header.
type sizeState uint8

const (
	sizeKnown  sizeState = iota
	sizeShort            // The size is how many bytes tell more.
	sizeBad              // No header has these bytes.
	sizeLocked           // The header needs a password.
)

// headerSize gives the size in the volume of the header at v.next. The error is
// the reason for sizeLocked.
func (m *VolumeMap) headerSize(v *mapVolume) (int64, sizeState, error) {
	switch {
	case v.family == RAR50 && v.encrypted:
		return m.cryptSize50(v)
	case v.family == RAR50:
		b := v.peek(v.next, headerPrefix)
		if len(b) < minHeader {
			if len(b) < 4 {
				return minHeader, sizeShort, nil
			}
			if _, _, err := readVint(b[4:]); errors.Is(err, errShort) {
				return minHeader, sizeShort, nil
			}
		}
		size, ok := vintSize(b)
		if !ok {
			return 0, sizeBad, nil
		}
		return size, sizeKnown, nil
	case v.encrypted:
		return m.cryptSize15(v)
	}
	b := v.peek(v.next, headerPrefix)
	if len(b) < minHeader {
		return minHeader, sizeShort, nil
	}
	size := int64(binary.LittleEndian.Uint16(b[5:]))
	if size < minHeader {
		return 0, sizeBad, nil
	}
	if b[2] == head15Sub && binary.LittleEndian.Uint16(b[3:])&long15 != 0 && size >= headerPrefix {
		if len(b) < headerPrefix {
			return headerPrefix, sizeShort, nil
		}
		size += int64(ownerNames(b))
	}
	return size, sizeKnown, nil
}

// vintSize gives the size of a header of RAR 5 from its start.
func vintSize(b []byte) (int64, bool) {
	size, n, err := readVint(b[4:])
	if err != nil || n > maxHeaderVint {
		return 0, false
	}
	return 4 + int64(n) + int64(size), true
}

// cryptSize50 gives the size of an encrypted header of RAR 5, with its
// initialization vector.
func (m *VolumeMap) cryptSize50(v *mapVolume) (int64, sizeState, error) {
	if v.keys == nil {
		keys, err := m.keys(v.crypt)
		if err != nil {
			return cryptPrefix, sizeLocked, err
		}
		v.keys = keys
	}
	b := v.peek(v.next, cryptPrefix)
	if len(b) < cryptPrefix {
		return cryptPrefix, sizeShort, nil
	}
	head, err := v.keys.decryptHeader(b)
	if err != nil {
		return 0, sizeBad, nil //nolint:nilerr // whole blocks always decrypt
	}
	size, ok := vintSize(head)
	if !ok {
		return 0, sizeBad, nil
	}
	return 16 + (size+15)&^15, sizeKnown, nil
}

func (m *VolumeMap) keys(b *block50) (*keys50, error) {
	p := parser50{opts: &m.r.opts, cache: &m.r.cache}
	return p.headerKeys(b)
}

// cryptSize15 gives the size of an encrypted header of RAR 3, with its salt.
func (m *VolumeMap) cryptSize15(v *mapVolume) (int64, sizeState, error) {
	b := v.peek(v.next, 24)
	if len(b) < 8 {
		return cryptPrefix, sizeShort, nil
	}
	if m.r.opts.Password == "" {
		return cryptPrefix, sizeLocked, fault(ErrPassword, "the headers are encrypted")
	}
	if len(b) < 24 {
		return 24, sizeShort, nil
	}
	head, err := m.decrypt15(b)
	if err != nil {
		return cryptPrefix, sizeLocked, err
	}
	size := int64(binary.LittleEndian.Uint16(head[5:]))
	disk := 8 + (size+15)&^15
	if size < minHeader || v.size > 0 && disk > v.size-v.next {
		// A wrong password can give any size.
		return 0, sizeBad, nil
	}
	return disk, sizeKnown, nil
}

// decrypt15 decrypts whole blocks of a header, which its salt is before.
func (m *VolumeMap) decrypt15(b []byte) ([]byte, error) {
	cipher, err := m.r.cache.RAR30([]byte(m.r.opts.Password), (*[8]byte)(b))
	if err != nil {
		return nil, cryptError(err)
	}
	if err := cipher.Decrypt(b[8:]); err != nil {
		return nil, cryptError(err)
	}
	return b[8:], nil
}

// read50 reads the header head of RAR 5, which is at v.next.
func (m *VolumeMap) read50(v *mapVolume, head []byte) error {
	disk := int64(len(head))
	if v.encrypted {
		var err error
		if head, err = v.keys.decryptHeader(head); err != nil {
			return err
		}
	}
	size, ok := vintSize(head)
	if !ok || size > int64(len(head)) {
		return errDamaged
	}
	head = head[:size]
	if crc32.ChecksumIEEE(head[4:]) != binary.LittleEndian.Uint32(head) {
		return errDamaged
	}
	p := parser50{source: headerSource(v.next, head)}
	b, err := p.block(v.next)
	if err != nil {
		return err
	}
	// The header is longer in the volume if it is encrypted.
	if b.off += disk - size; b.size > math.MaxInt64-b.off {
		return fault(ErrFormat, "the size of the data overflows")
	}
	if !v.hasMain {
		return m.readMain50(v, b)
	}
	block := mapBlock{kind: SegmentHeader, start: v.next, data: b.next(), end: b.next()}
	switch b.kind {
	case head50File, head50Service:
		f, err := parseFile(b)
		if err != nil {
			return err
		}
		block.kind, block.name, block.data = SegmentService, f.name, b.off
		if b.kind == head50File {
			locked := f.crypt != nil && f.crypt.version != 0
			if err := mappable(f.name, locked, f.solid(), f.stored()); err != nil {
				return err
			}
			block.kind, block.file = SegmentFile, f
		}
	case head50Crypt:
		return fault(ErrUnsupported, "an encryption header after the main header")
	case head50End:
		flags, _, _ := readVint(b.body)
		v.ended = true
		v.last = v.last || flags&end50NextVolume == 0
	}
	v.blocks = append(v.blocks, block)
	v.next = block.end
	return nil
}

// readMain50 reads the main header of RAR 5, or the encryption header before it.
func (m *VolumeMap) readMain50(v *mapVolume, b *block50) error {
	switch {
	case b.kind == head50Crypt && !v.encrypted:
		keys, err := m.keys(b)
		if err != nil && !errors.Is(err, ErrPassword) && !errors.Is(err, ErrWrongPassword) {
			return err
		}
		v.encrypted, v.crypt, v.keys = true, b, keys
	case b.kind == head50Main:
		var info volume50
		if err := info.parseMain(b); err != nil {
			return err
		}
		if info.flags&main50Solid != 0 {
			return errSolidMap
		}
		if info.number > math.MaxInt64 {
			return fault(ErrFormat, "the number of the volume is too large")
		}
		v.hasMain, v.recorded = true, 0
		if info.flags&main50Volume != 0 {
			v.recorded = int64(info.number)
		} else {
			v.last = true
		}
	default:
		return fault(ErrFormat, "the main header is missing")
	}
	v.next = b.next()
	return nil
}

// read15 reads the header head of RAR 1.5 to 4, which is at v.next.
func (m *VolumeMap) read15(v *mapVolume, head []byte) error {
	disk := int64(len(head))
	if v.encrypted {
		var err error
		if head, err = m.decrypt15(head); err != nil {
			return err
		}
		size := int(binary.LittleEndian.Uint16(head[5:]))
		if size < minHeader || size > len(head) {
			return errDamaged
		}
		head = head[:size]
		if len(v.blocks) == 0 && uint16(crc32.ChecksumIEEE(head[2:])) != binary.LittleEndian.Uint16(head) {
			// A wrong password can give a type whose checksum does not count.
			if h, err := parseHead(head); err != nil || !h.checked() {
				return errDamaged
			}
		}
	}
	p := parser15{source: headerSource(v.next, head)}
	b, err := p.block(v.next)
	if err != nil {
		return damaged15(err)
	}
	b.total += disk - int64(len(head))
	if !v.hasMain {
		return damaged15(v.readMain15(b))
	}
	block := mapBlock{kind: SegmentHeader, start: v.next, end: v.next + b.total}
	block.data = block.end
	switch b.kind {
	case head15File, head15NewSub:
		f, err := parseFile15(b)
		if err != nil {
			return err
		}
		if f.packed > uint64(math.MaxInt64-block.end) {
			return fault(ErrFormat, "the size of the data overflows")
		}
		block.end += int64(f.packed) - b.add
		block.kind, block.name, block.data = SegmentService, f.name, block.end-int64(f.packed)
		f.off = block.data
		if b.kind == head15File {
			// The ciphers before RAR 3 cannot start in the middle.
			locked := f.encrypted() && f.version < 29
			if err := mappable(f.name, locked, f.solid(), f.stored()); err != nil {
				return err
			}
			block.kind, block.file = SegmentFile, f
		}
	case head15Comment:
		if _, err := parseComment(b.head); err != nil {
			return damaged15(err)
		}
	case head15Protect:
		if validProtect(b) {
			block.kind, block.data = SegmentService, block.end-b.add
		}
	case head15End:
		var end volume15
		end.parseEnd(b)
		v.ended = true
		if end.numbered {
			v.recorded = int64(end.number)
			v.last = v.last || !end.nextVolume
		}
	}
	v.blocks = append(v.blocks, block)
	v.next = block.end
	return nil
}

func damaged15(err error) error {
	if errors.Is(err, errSum15) {
		return errDamaged
	}
	return err
}

// readMain15 reads the main header of RAR 1.5 to 4.
func (v *mapVolume) readMain15(b *block15) error {
	switch {
	case b.kind != head15Main:
		return fault(ErrFormat, "the main header is missing")
	case len(b.head) < main15Size:
		return fault(ErrFormat, "the main header is too small")
	case b.flags&main15EncryptVer != 0 && len(b.head) == main15Size:
		return errShort
	case b.flags&main15Solid != 0:
		return errSolidMap
	}
	if b.flags&main15Comment != 0 {
		if end := commentEnd(b.head, main15Size); end > 0 {
			if _, err := parseComment(b.head[main15Size:end]); err != nil {
				return err
			}
		}
	}
	v.hasMain, v.flags = true, b.flags
	v.encrypted = b.flags&main15Password != 0
	v.last = b.flags&main15Volume == 0
	if v.last || b.flags&main15FirstVolume != 0 {
		v.recorded = 0
	}
	v.next += int64(len(b.head))
	return nil
}

// validProtect tells whether the sizes in a recovery record of RAR 2.0 agree.
func validProtect(b *block15) bool {
	if len(b.head) != 26 || b.flags&long15 == 0 {
		return false
	}
	sectors, blocks := binary.LittleEndian.Uint16(b.head[12:]), binary.LittleEndian.Uint32(b.head[14:])
	return b.add == int64(blocks)*2+int64(sectors)*512
}

var errSolidMap = fault(ErrUnsupported, "a solid archive has no map")

// mappable tells why the bytes of a file have no place of their own. locked
// tells that the file has a cipher that the map does not know.
func mappable(name string, locked, solid, stored bool) error {
	switch {
	case locked:
		return fault(ErrUnsupported, "the encryption of the file "+strconv.Quote(name)+" has no map")
	case solid:
		return errSolidMap
	case !stored:
		return fault(ErrUnsupported, "the file "+strconv.Quote(name)+" is compressed")
	}
	return nil
}

// headerSource gives a source that holds only the header at an offset.
func headerSource(off int64, head []byte) source {
	return source{r: headerReader{off, head}, size: off + int64(len(head))}
}

type headerReader struct {
	off  int64
	head []byte
}

func (h headerReader) ReadAt(b []byte, off int64) (int, error) {
	n := copy(b, h.head[off-h.off:])
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// window gives the range of the bytes that the next header needs.
func (m *VolumeMap) window(v *mapVolume) (from, to int64) {
	switch {
	case v.ended:
		return v.next, v.next
	case v.family == 0:
		return 0, int64(len(sig50))
	case v.damaged > 0:
		return v.next, v.next + v.damaged
	}
	size, state, _ := m.headerSize(v)
	if state == sizeBad {
		size = minHeader
	}
	return v.next, v.next + size
}

// peek gives a copy of at most n bytes from off on, up to the first one that is
// missing.
func (v *mapVolume) peek(off, n int64) []byte {
	var b []byte
	for n > 0 {
		part := v.run(off)
		if len(part) == 0 {
			break
		}
		part = part[:min(int64(len(part)), n)]
		b = append(b, part...)
		off += int64(len(part))
		n -= int64(len(part))
	}
	return b
}

// run gives the bytes from off on that are in one piece.
func (v *mapVolume) run(off int64) []byte {
	if off >= v.fresh.off && off < v.fresh.end() {
		return v.fresh.b[off-v.fresh.off:]
	}
	for _, r := range v.held {
		if off < r.off || off >= r.end() {
			continue
		}
		end := r.end()
		if len(v.fresh.b) > 0 && off < v.fresh.off {
			end = min(end, v.fresh.off)
		}
		return r.b[off-r.off : end-r.off]
	}
	return nil
}

// keep puts a copy of the fresh bytes in the held ones, and drops all that are
// not in the range.
func (v *mapVolume) keep(from, to int64) {
	var runs []heldRun
	add := func(off int64, b []byte) {
		end := min(off+int64(len(b)), to)
		start := max(off, from)
		if start >= end {
			return
		}
		b = b[start-off : end-off : end-off]
		if n := len(runs); n > 0 && runs[n-1].end() == start {
			runs[n-1].b = append(runs[n-1].b, b...)
			return
		}
		runs = append(runs, heldRun{off: start, b: b})
	}
	fresh := heldRun{off: max(v.fresh.off, from)}
	if end := min(v.fresh.end(), to); fresh.off < end {
		fresh.b = slices.Clone(v.fresh.b[fresh.off-v.fresh.off : end-v.fresh.off])
	}
	v.fresh = heldRun{}
	for _, r := range v.held {
		before := min(max(fresh.off-r.off, 0), int64(len(r.b)))
		after := min(max(fresh.end()-r.off, before), int64(len(r.b)))
		add(r.off, r.b[:before])
		if before < int64(len(r.b)) {
			add(fresh.off, fresh.b)
			fresh.b = nil
			fresh.off = r.off + after
		}
		add(r.off+after, r.b[after:])
	}
	add(fresh.off, fresh.b)
	v.held = runs
}

// reorder gives each volume the position in its headers, or else the one in its
// name if no other volume has it.
func (m *VolumeMap) reorder() {
	if m.err != nil {
		return
	}
	at := make(map[int64]int)
	misnamed := false
	for i, v := range m.volumes {
		if !v.hasMain || v.recorded < 0 {
			continue
		}
		if _, taken := at[v.recorded]; taken {
			m.stop(i, fault(ErrVolume, "another volume has the same number"))
			return
		}
		at[v.recorded] = i
		hint := v.hinted()
		misnamed = misnamed || hint >= 0 && hint != v.recorded
	}
	// If one name is wrong, the others can be wrong too.
	if !misnamed {
		hinted := make(map[int64]int)
		for i, v := range m.volumes {
			if !v.hasMain || v.recorded >= 0 {
				continue
			}
			hint := v.hinted()
			if _, twice := hinted[hint]; twice {
				i = -1
			}
			hinted[hint] = i
		}
		for hint, i := range hinted {
			if _, taken := at[hint]; hint >= 0 && i >= 0 && !taken {
				at[hint] = i
			}
		}
	}
	for _, v := range m.volumes {
		v.position = -1
	}
	m.order = m.order[:0]
	for position, i := range at {
		m.volumes[i].position = position
		m.order = append(m.order, i)
	}
	slices.SortFunc(m.order, func(a, b int) int {
		return cmp.Compare(m.volumes[a].position, m.volumes[b].position)
	})
}

// resolve finds where the data of each part belongs. A file goes on from the
// last file of a volume to the first file of the next one.
func (m *VolumeMap) resolve() {
	for i, v := range m.volumes {
		for j := range v.blocks {
			b := &v.blocks[j]
			b.at = mapPlace{}
			if b.kind == SegmentFile && !b.file.splitBefore() {
				b.at = mapPlace{known: true, id: MappedID{Volume: i, Offset: b.start}}
			}
		}
	}
	isFile := func(b mapBlock) bool { return b.kind == SegmentFile }
	for k := 1; k < len(m.order); k++ {
		v, w := m.volumes[m.order[k-1]], m.volumes[m.order[k]]
		if v.position+1 != w.position {
			continue
		}
		first := slices.IndexFunc(w.blocks, isFile)
		last := len(v.blocks) - 1
		for last >= 0 && !isFile(v.blocks[last]) {
			last--
		}
		if first < 0 || last < 0 {
			continue
		}
		from, to := &v.blocks[last], &w.blocks[first]
		if !from.at.known || !from.file.splitAfter() || !to.file.splitBefore() || from.name != to.name {
			continue
		}
		off := from.at.off + from.end - from.data
		if to.end-to.data > math.MaxInt64-off {
			continue
		}
		to.at = mapPlace{known: true, id: from.at.id, off: off}
	}
}

// hinted gives the position in the name of a volume of RAR 1.5 to 4, or -1. A
// first volume does not start with the rest of a file.
func (v *mapVolume) hinted() int64 {
	if v.family != RAR15 {
		return -1
	}
	index, part := nameIndex(v.name)
	if part != (v.flags&main15NewNames != 0) {
		if !part {
			return -1
		}
		index = 0
	}
	if index == 0 {
		for i := range v.blocks {
			if b := &v.blocks[i]; b.kind == SegmentFile {
				if b.file.splitBefore() {
					return -1
				}
				break
			}
		}
	}
	return index
}
