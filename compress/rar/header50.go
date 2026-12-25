// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rar50.rs and src/rar50/framing.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

// sig50 starts an archive of RAR 5 or RAR 7.
const sig50 = "Rar!\x1a\x07\x01\x00"

// The types of block.
const (
	head50Main    = 1
	head50File    = 2
	head50Service = 3
	head50Crypt   = 4
	head50End     = 5
)

// The flags of every block.
const (
	hfl50Extra       = 1 << 0
	hfl50Data        = 1 << 1
	hfl50SkipUnknown = 1 << 2
	hfl50SplitBefore = 1 << 3
	hfl50SplitAfter  = 1 << 4
)

// The flags of the main header.
const (
	main50Volume       = 1 << 0
	main50VolumeNumber = 1 << 1
	main50Solid        = 1 << 2
	main50Recovery     = 1 << 3
	main50Locked       = 1 << 4
)

// The flags of a file header.
const (
	file50Directory   = 1 << 0
	file50Mtime       = 1 << 1
	file50CRC32       = 1 << 2
	file50UnknownSize = 1 << 3
)

// The records of the extra area of a file header.
const (
	extra50Crypt   = 1
	extra50Hash    = 2
	extra50Time    = 3
	extra50Version = 4
	extra50Redir   = 5
	extra50Subdata = 7
)

const (
	// end50NextVolume is the flag of an end header that another volume follows.
	end50NextVolume = 1
	// info50Solid is the bit of the compression info of a solid file.
	info50Solid = 0x40
	// headerStep is the most that a header takes in memory before its bytes
	// arrive.
	headerStep = 1 << 20
)

// errShort reports a header field that runs past its area. At the top of a
// block it also means that the file ends inside the header.
var errShort = fault(ErrFormat, "a header is cut short")

// fields reads the fields of a header. The first fault stays in err, and every
// later read gives zero.
type fields struct {
	b   []byte
	pos int
	err error
}

func (f *fields) fail(err error) {
	if f.err == nil {
		f.err = err
	}
}

// vint reads a number of a variable length.
func (f *fields) vint() uint64 {
	if f.err != nil {
		return 0
	}
	v, n, err := readVint(f.b[f.pos:])
	f.pos += n
	f.fail(err)
	return v
}

// bytes reads n bytes. They stay part of the header.
func (f *fields) bytes(n uint64) []byte {
	if f.err == nil && n > uint64(len(f.b)-f.pos) {
		f.err = errShort
	}
	if f.err != nil {
		return nil
	}
	b := f.b[f.pos : f.pos+int(n)]
	f.pos += int(n)
	return b
}

func (f *fields) u32() uint32 {
	if b := f.bytes(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

func (f *fields) u64() uint64 {
	if b := f.bytes(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

// more tells whether bytes are left.
func (f *fields) more() bool {
	return f.err == nil && f.pos < len(f.b)
}

// readVint reads a number of 1 to 10 bytes, with 7 bits in each.
func readVint(b []byte) (uint64, int, error) {
	var v uint64
	for i := range 10 {
		if i >= len(b) {
			return 0, 0, errShort
		}
		if i == 9 && b[i]&0x7e != 0 {
			return 0, 0, fault(ErrFormat, "a number overflows 64 bits")
		}
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i]&0x80 == 0 {
			return v, i + 1, nil
		}
	}
	return 0, 0, fault(ErrFormat, "a number is too long")
}

// block50 is the common part of a header.
type block50 struct {
	kind  uint64
	flags uint64
	body  []byte // The fields of the type of the block.
	extra []byte
	// start is where the header starts in the volume, off where its data
	// starts and size the length of the data.
	start, off, size int64
}

// next gives the offset of the next block.
func (b *block50) next() int64 {
	return b.off + b.size
}

// file50 is a file header or a service header.
type file50 struct {
	block50
	fileFlags uint64
	unpacked  uint64
	attr      uint64
	mtime     uint32
	hasMtime  bool
	crc       uint32
	info      uint64
	host      uint64
	name      string
	version   uint64

	hashType uint64
	hash     []byte
	hasHash  bool

	crypt *crypt50

	redir     uint64
	redirFlag uint64
	target    string
	hasRedir  bool

	times   [3]time.Time // Modified, created and accessed.
	owner   *Owner
	subdata []byte
}

// crypt50 is the record of an encrypted file.
type crypt50 struct {
	version, flags uint64
	count          byte
	salt, iv       [16]byte
	check          *[12]byte
}

func (f *file50) splitBefore() bool { return f.flags&hfl50SplitBefore != 0 }
func (f *file50) splitAfter() bool  { return f.flags&hfl50SplitAfter != 0 }
func (f *file50) stored() bool      { return f.info>>7&7 == 0 }
func (f *file50) solid() bool       { return f.info&info50Solid != 0 }
func (f *file50) dir() bool         { return f.fileFlags&file50Directory != 0 }
func (f *file50) sizeKnown() bool   { return f.fileFlags&file50UnknownSize == 0 }
func (f *file50) hasCRC() bool      { return f.fileFlags&file50CRC32 != 0 }

// usesMAC tells whether the checksums are changed with the key.
func (f *file50) usesMAC() bool { return f.crypt != nil && f.crypt.flags&2 != 0 }

// dictionary gives the size of the dictionary, and whether the data uses the
// distances of RAR 7.
func (f *file50) dictionary() (size int64, v7 bool, err error) {
	power, fraction := f.info>>10&31, f.info>>15&31
	compat := f.info&0x100000 != 0
	switch f.info & 0x3f {
	case 0:
		if fraction != 0 || compat {
			return 0, false, fault(ErrFormat, "the dictionary size has the form of RAR 7")
		}
		if power > 15 {
			return 0, false, fault(ErrFormat, "the dictionary size is over 4 GiB")
		}
		return 128 << 10 << power, false, nil
	case 1:
		return int64(fraction+32) << (power + 12), !compat, nil
	}
	return 0, false, fault(ErrUnsupported, "an unknown version of the compression")
}

// volume50 is one volume of a RAR 5 archive.
type volume50 struct {
	r         io.ReaderAt
	sfx       int64 // Where the archive starts in the file.
	flags     uint64
	number    uint64
	numbered  bool
	encrypted bool

	name     string // The name of the archive, from its metadata.
	created  time.Time
	files    []*file50
	services []*file50
	// fileOf holds, for each service, the number of files before it.
	fileOf []int

	hasEnd     bool
	nextVolume bool
	cut        bool  // The file ends before the end of the archive.
	recovery   int64 // Where the recovery record starts, or 0.
}

// source reads the bytes of one volume.
type source struct {
	r    io.ReaderAt
	sfx  int64 // Where the archive starts in the file.
	size int64 // The size from sfx to the end.
}

// read gives n bytes at the offset of the archive.
func (s *source) read(off, n int64) ([]byte, error) {
	b := make([]byte, 0, min(n, headerStep))
	for int64(len(b)) < n {
		at := len(b)
		k := int(min(n-int64(at), headerStep))
		b = append(b, make([]byte, k)...)
		if m, err := s.r.ReadAt(b[at:], s.sfx+off+int64(at)); m < k {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return b, nil
}

// parser50 reads the headers of one volume.
type parser50 struct {
	source
	keys  *keys50
	opts  *ReaderOptions
	cache *keyCache
}

// block reads the header at pos.
func (p *parser50) block(pos int64) (*block50, error) {
	left := p.size - pos
	prefix, disk := int64(14), int64(0)
	var head []byte
	var err error
	if p.keys == nil {
		if left < 5 {
			return nil, errShort
		}
		if head, err = p.read(pos, min(left, prefix)); err != nil {
			return nil, err
		}
	} else {
		if left < 32 {
			return nil, errShort
		}
		if head, err = p.read(pos, 32); err != nil {
			return nil, err
		}
		if head, err = p.keys.decryptHeader(head); err != nil {
			return nil, err
		}
	}
	size, n, err := readVint(head[4:])
	if err != nil {
		return nil, err
	}
	if size > math.MaxInt64-64 {
		return nil, fault(ErrFormat, "the size of a header overflows")
	}
	total := 4 + int64(n) + int64(size)
	disk = total
	if p.keys != nil {
		disk = 16 + (total+15)&^15
	}
	if disk > left {
		return nil, errShort
	}
	if head, err = p.read(pos, disk); err != nil {
		return nil, err
	}
	if p.keys != nil {
		if head, err = p.keys.decryptHeader(head); err != nil {
			return nil, err
		}
		head = head[:total]
	}
	if crc32.ChecksumIEEE(head[4:]) != binary.LittleEndian.Uint32(head) {
		return nil, fault(ErrFormat, "the checksum of a header does not match")
	}

	f := fields{b: head, pos: 4 + n}
	b := &block50{start: p.sfx + pos, off: p.sfx + pos + disk}
	b.kind = f.vint()
	b.flags = f.vint()
	var extra, data uint64
	if b.flags&hfl50Extra != 0 {
		extra = f.vint()
	}
	if b.flags&hfl50Data != 0 {
		data = f.vint()
	}
	if f.err == nil && extra > uint64(len(head)-f.pos) {
		f.err = errShort
	}
	if f.err != nil {
		return nil, f.err
	}
	if data > uint64(math.MaxInt64-b.off) {
		return nil, fault(ErrFormat, "the size of the data overflows")
	}
	b.size = int64(data)
	b.body = head[f.pos : len(head)-int(extra)]
	b.extra = head[len(head)-int(extra):]
	return b, nil
}

// records calls handle for each record of an extra area. A record that does
// not fit ends the area, because RAR reads such headers too.
//
// WinRAR 5.21 and earlier wrote the size of the last record of a service one
// too small. A single byte that is left after that record belongs to it.
func records(extra []byte, service bool, handle func(kind uint64, data []byte) error) error {
	for len(extra) > 0 {
		size, n, err := readVint(extra)
		if err != nil || size == 0 || size > uint64(len(extra)-n) {
			return nil //nolint:nilerr // a bad record ends the area
		}
		record, rest := extra[n:n+int(size)], extra[n+int(size):]
		kind, k, err := readVint(record)
		if err != nil {
			return nil //nolint:nilerr // a bad record ends the area
		}
		if service && kind == extra50Subdata && len(rest) == 1 {
			record, rest = extra[n:], nil
		}
		if err := handle(kind, record[k:]); err != nil {
			return err
		}
		extra = rest
	}
	return nil
}

// parseMain reads the main header into v.
func (v *volume50) parseMain(b *block50) error {
	f := fields{b: b.body}
	v.flags = f.vint()
	if v.flags&main50VolumeNumber != 0 {
		v.number, v.numbered = f.vint(), true
	}
	if f.err != nil {
		return f.err
	}
	return records(b.extra, false, func(kind uint64, data []byte) error {
		f := fields{b: data}
		switch kind {
		case 1: // The locator.
			flags := f.vint()
			if flags&1 != 0 {
				f.vint()
			}
			if flags&2 != 0 {
				if off := f.vint(); off != 0 && v.recovery == 0 && off <= math.MaxInt64-uint64(b.start) {
					v.recovery = b.start + int64(off)
				}
			}
		case 2: // The metadata of the archive.
			flags := f.vint()
			if flags&1 != 0 {
				name := string(f.bytes(f.vint()))
				v.name, _, _ = strings.Cut(name, "\x00")
			}
			if flags&2 != 0 {
				switch {
				case flags&4 == 0:
					v.created = filetime(f.u64())
				case flags&8 == 0:
					v.created = time.Unix(int64(f.u32()), 0)
				default:
					ns := f.u64()
					v.created = time.Unix(int64(ns/1e9), int64(ns%1e9))
				}
			}
			if f.err == nil && f.more() {
				return fault(ErrFormat, "the metadata of the archive has more bytes than fields")
			}
		}
		return f.err
	})
}

// filetime converts a time of Windows, in steps of 100 ns from 1601.
func filetime(ticks uint64) time.Time {
	const epoch = 11644473600 // The seconds from 1601 to 1970.
	return time.Unix(int64(ticks/1e7)-epoch, int64(ticks%1e7)*100)
}

// parseFile reads a file header or a service header.
func parseFile(b *block50) (*file50, error) {
	h := &file50{block50: *b}
	f := fields{b: b.body}
	h.fileFlags = f.vint()
	h.unpacked = f.vint()
	h.attr = f.vint()
	if h.fileFlags&file50Mtime != 0 {
		h.mtime, h.hasMtime = f.u32(), true
	}
	if h.hasCRC() {
		h.crc = f.u32()
	}
	h.info = f.vint()
	h.host = f.vint()
	h.name = string(f.bytes(f.vint()))
	if f.err != nil {
		return nil, f.err
	}
	service := b.kind == head50Service
	if err := records(b.extra, service, func(kind uint64, data []byte) error {
		return h.parseRecord(kind, data, service)
	}); err != nil {
		return nil, err
	}
	if h.hasMtime {
		h.times[0] = time.Unix(int64(h.mtime), 0)
	}
	return h, nil
}

// parseRecord reads a record of the extra area of a file header.
func (f *file50) parseRecord(kind uint64, data []byte, service bool) error {
	r := fields{b: data}
	switch kind {
	case extra50Crypt:
		c := &crypt50{version: r.vint(), flags: r.vint()}
		if b := r.bytes(1); b != nil {
			c.count = b[0]
		}
		copy(c.salt[:], r.bytes(16))
		copy(c.iv[:], r.bytes(16))
		if c.flags&1 != 0 {
			c.check = new([12]byte)
			copy(c.check[:], r.bytes(12))
		}
		if r.err == nil && r.more() {
			return fault(ErrFormat, "the encryption record has more bytes than fields")
		}
		f.crypt = c
	case extra50Hash:
		f.hashType = r.vint()
		if r.err == nil {
			f.hash, f.hasHash = data[r.pos:], true
		}
	case extra50Time:
		// RAR reads an archive with a time that it cannot read.
		f.parseTimes(data)
		return nil
	case extra50Version:
		r.vint()
		pos := r.pos
		r = fields{b: data, pos: pos}
		if v := r.vint(); r.err == nil && v != 0 && !service {
			f.name += ";" + strconv.FormatUint(v, 10)
			f.version = v
		}
		return nil
	case extra50Redir:
		f.redir = r.vint()
		f.redirFlag = r.vint()
		n := r.vint()
		if r.err == nil && n != uint64(len(data)-r.pos) {
			return fault(ErrFormat, "the link record does not match its size")
		}
		f.target, f.hasRedir = string(r.bytes(n)), true
	case extra50Owner:
		f.owner = parseOwner50(data)
	case extra50Subdata:
		f.subdata = data
	}
	return r.err
}

// parseTimes reads the record of the times. The fractions of all times of Unix
// follow all of their seconds. If a part of the record is not good, only the
// time of the last change is kept, as in rars.
func (f *file50) parseTimes(data []byte) {
	r := fields{b: data}
	flags := r.vint()
	unix := flags&1 != 0
	var times [3]time.Time
	f.times = times
	for i := range times {
		if flags&(2<<i) == 0 {
			continue
		}
		var t time.Time
		if unix {
			t = time.Unix(int64(r.u32()), 0)
		} else {
			t = filetime(r.u64())
		}
		if r.err == nil {
			times[i] = t
		}
	}
	good := r.err == nil && flags&^0x1f == 0 && (unix || flags&0x10 == 0)
	if unix && flags&0x10 != 0 {
		for i := range times {
			if flags&(2<<i) == 0 {
				continue
			}
			ns := r.u32()
			if r.err != nil || ns >= 1e9 {
				good = false
				continue
			}
			times[i] = times[i].Add(time.Duration(ns))
		}
	}
	if good && r.err == nil && !r.more() {
		f.times = times
		return
	}
	if s := times[0].Unix(); s >= 0 && s <= math.MaxUint32 {
		f.times[0] = times[0]
	}
}

// parse reads the headers of the volume.
func (p *parser50) parse() (*volume50, error) {
	v := &volume50{r: p.r, sfx: p.sfx}
	pos := int64(len(sig50))
	first, err := p.block(pos)
	if err != nil {
		return nil, err
	}
	if first.kind == head50Crypt {
		if p.keys, err = p.headerKeys(first); err != nil {
			return nil, err
		}
		v.encrypted = true
		pos = first.next() - p.sfx
		if first, err = p.block(pos); err != nil {
			return nil, err
		}
	}
	if first.kind != head50Main {
		return nil, fault(ErrFormat, "the main header is missing")
	}
	if err := v.parseMain(first); err != nil {
		return nil, err
	}
	if first.next()-p.sfx > p.size {
		return nil, errShort
	}
	mainPos := pos
	pos = first.next() - p.sfx
	if pos, err = p.parseBlocks(v, pos); err != nil {
		return nil, err
	}
	return v, p.checkCut(v, first, mainPos, pos)
}

// parseBlocks reads the blocks after the main header, and gives the offset
// where it stopped. An archive whose end is cut off is read as far as its files
// are whole.
func (p *parser50) parseBlocks(v *volume50, pos int64) (int64, error) {
	for pos < p.size && !v.hasEnd {
		b, err := p.block(pos)
		if errors.Is(err, errShort) {
			cut, cerr := p.cutHeader(v, pos)
			if cerr != nil {
				return pos, cerr
			}
			if !cut {
				return pos, err
			}
			v.cut = true
			return pos, nil
		}
		if err != nil {
			return pos, err
		}
		whole := b.next()-p.sfx <= p.size
		switch b.kind {
		case head50File:
			if !whole {
				return pos, errShort
			}
			f, err := parseFile(b)
			if err != nil {
				return pos, err
			}
			v.files = append(v.files, f)
		case head50Service:
			f, err := parseFile(b)
			if err != nil {
				return pos, err
			}
			if f.name == "RR" {
				v.recovery = b.start
			}
			if whole {
				v.services = append(v.services, f)
				v.fileOf = append(v.fileOf, len(v.files))
			}
		case head50Crypt:
			if !whole {
				return pos, errShort
			}
			return pos, fault(ErrUnsupported, "an encryption header after the main header")
		case head50Main:
			if !whole {
				return pos, errShort
			}
		case head50End:
			if whole {
				v.hasEnd = true
				flags, _, _ := readVint(b.body)
				v.nextVolume = flags&end50NextVolume != 0
			}
		}
		if !whole {
			v.cut = true
			return pos, nil
		}
		pos = b.next() - p.sfx
	}
	return pos, nil
}

// checkCut looks at an archive that has no end header. The locator can show
// that more than the end is missing.
func (p *parser50) checkCut(v *volume50, main *block50, mainPos, pos int64) error {
	if v.hasEnd || v.cut {
		return nil
	}
	v.cut = true
	due := false
	lost := false
	_ = records(main.extra, false, func(kind uint64, data []byte) error {
		if kind != 1 {
			return nil
		}
		f := fields{b: data}
		flags := f.vint()
		for bit := range 2 {
			if flags&(1<<bit) == 0 {
				continue
			}
			off := f.vint()
			if at := uint64(mainPos) + off; f.err == nil && at >= uint64(p.size) {
				due = due || at == uint64(pos)
				lost = true
			}
		}
		return nil
	})
	if lost && !due {
		return fault(ErrFormat, "the main header points past the end of the archive")
	}
	return nil
}

// cutHeader tells whether the header at pos is cut by the end of the file, and
// is not the header of a file. The files before it are then whole. If it is the
// recovery record, v gets its offset.
func (p *parser50) cutHeader(v *volume50, pos int64) (bool, error) {
	const peek = 256
	left := p.size - pos
	var rest []byte
	var err error
	if p.keys == nil {
		rest, err = p.read(pos, min(left, peek))
	} else {
		left = max(left-16, 0) &^ 15
		if left > 0 {
			if rest, err = p.read(pos, 16+min(left, peek)); err == nil {
				rest, err = p.keys.decryptHeader(rest)
			}
		}
	}
	if err != nil {
		return false, err
	}
	kind, name, cut := cutKind(rest, left)
	switch {
	case !cut, kind == head50File:
		return false, nil
	case kind == 0 && p.keys != nil && len(rest) > 0:
		// A cut leaves the first block of the cipher whole, so a type that
		// makes no sense is damage.
		return false, nil
	case kind == head50Service && name == "RR":
		v.recovery = p.sfx + pos
	}
	return true, nil
}

// cutKind reads the type and the name of a header that the end of the file
// cuts. The type is 0 when it is not known. cut is false if the header is whole.
func cutKind(rest []byte, left int64) (kind uint64, name string, cut bool) {
	f := fields{b: rest}
	f.bytes(4)
	size := f.vint()
	if f.err != nil {
		return 0, "", int64(len(rest)) == left
	}
	if size <= uint64(left) && int64(f.pos)+int64(size) <= left {
		return 0, "", false
	}
	kind = f.vint()
	if f.err != nil {
		return 0, "", true
	}
	switch kind {
	case head50End:
		return kind, "", true
	case head50File, head50Service:
	default:
		return 0, "", true
	}
	flags := f.vint()
	if flags&hfl50Extra != 0 {
		f.vint()
	}
	if flags&hfl50Data != 0 {
		f.vint()
	}
	flags = f.vint()
	f.vint()
	f.vint()
	if flags&file50Mtime != 0 {
		f.u32()
	}
	if flags&file50CRC32 != 0 {
		f.u32()
	}
	f.vint()
	f.vint()
	return kind, string(f.bytes(f.vint())), true
}
