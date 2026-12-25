// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rar15_40.rs, src/filename.rs and
// src/file_times.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math"
	"strings"
	"time"
	"unicode/utf16"
)

// The types of block of RAR 1.5 to 4.
const (
	head15Mark    = 0x72
	head15Main    = 0x73
	head15File    = 0x74
	head15Comment = 0x75
	head15AV      = 0x76
	head15Sub     = 0x77
	head15Protect = 0x78
	head15Sign    = 0x79
	head15NewSub  = 0x7a
	head15End     = 0x7b
)

// long15 is the flag of a block with data after it.
const long15 = 0x8000

// The flags of the main header.
const (
	main15Volume      = 0x0001
	main15Comment     = 0x0002
	main15Lock        = 0x0004
	main15Solid       = 0x0008
	main15NewNames    = 0x0010
	main15Protect     = 0x0040
	main15Password    = 0x0080
	main15FirstVolume = 0x0100
	main15EncryptVer  = 0x0200
)

// The flags of a file header.
const (
	file15SplitBefore = 0x0001
	file15SplitAfter  = 0x0002
	file15Password    = 0x0004
	file15Comment     = 0x0008
	file15Solid       = 0x0010
	file15Large       = 0x0100
	file15Unicode     = 0x0200
	file15Salt        = 0x0400
	file15Version     = 0x0800
	file15ExtTime     = 0x1000
	file15Directory   = 0x00e0
)

// The flags of the end header.
const (
	end15NextVolume = 0x0001
	end15DataCRC    = 0x0002
	end15VolNumber  = 0x0008
)

const (
	main15Size    = 13 // The main header without its comment.
	comment15Size = 13 // The header of a comment.
)

// block15 is a header of RAR 1.5 to 4.
type block15 struct {
	kind  byte
	flags uint16
	head  []byte // The header, with the parts that every header has.
	add   int64  // The low 32 bits of the size of the data.
	start int64  // Where the header starts in the archive.
	// total is the size of the header in the file, and of the data in add.
	total int64
}

// file15 is a file header, or the header of a service of RAR 3.
type file15 struct {
	block15
	packed, unpacked uint64
	host             byte
	crc              uint32
	mtime            uint32
	version          byte
	method           byte
	attr             uint32
	name             string
	salt             *[8]byte
	comment          []byte // The comment block in the header, or nil.
	ext              []byte // The times.
	subdata          []byte // The fields of a service.
	off              int64  // Where the data starts in the file.
}

func (f *file15) splitBefore() bool { return f.flags&file15SplitBefore != 0 }
func (f *file15) splitAfter() bool  { return f.flags&file15SplitAfter != 0 }
func (f *file15) encrypted() bool   { return f.flags&file15Password != 0 }
func (f *file15) solid() bool       { return f.flags&file15Solid != 0 }
func (f *file15) stored() bool      { return f.method == 0x30 }

func (f *file15) dir() bool {
	return f.flags&file15Directory == file15Directory || f.version < 20 && f.attr&0x10 != 0
}

// sizeKnown tells whether the header has the size of the file. An archive that
// rar wrote from a pipe has it only in the last volume.
func (f *file15) sizeKnown() bool {
	return !f.splitAfter() || f.flags&file15Large == 0 || f.unpacked != math.MaxUint64
}

// volume15 is one volume of RAR 1.5 to 4.
type volume15 struct {
	flags    uint16
	files    []*file15
	comment  *comment15 // The first comment block, or nil.
	service  *file15    // The comment of RAR 3, or nil.
	services []*file15  // The other services that belong to a file.
	// fileOf holds, for each of the services, the number of files before it.
	fileOf   []int
	recovery int64
	// protected is the size of what the recovery record covers, and parity the
	// number of its sectors.
	protected, parity int64
	after             []after15

	hasEnd     bool
	nextVolume bool
	numbered   bool
	number     uint16
	cut        bool
}

// parser15 reads the headers of one volume.
type parser15 struct {
	source
	encrypted bool
	first     bool // No encrypted header was read yet.
	opts      *ReaderOptions
	cache     *keyCache
	// salt takes the place of the salt before an encrypted header, for a repair.
	salt *[8]byte
}

// parseHead reads the parts that every header has, and checks its checksum. b
// starts with the header and can be longer.
func parseHead(b []byte) (*block15, error) {
	if len(b) < 7 {
		return nil, errShort
	}
	size := int(binary.LittleEndian.Uint16(b[5:]))
	if size < 7 {
		return nil, fault(ErrFormat, "a header is too small")
	}
	h := &block15{kind: b[2], flags: binary.LittleEndian.Uint16(b[3:])}
	if h.flags&long15 != 0 {
		if len(b) < 11 {
			return nil, errShort
		}
		h.add = int64(binary.LittleEndian.Uint32(b[7:]))
	}
	if size > len(b) {
		return nil, errShort
	}
	h.head = b[:size]
	h.total = int64(size) + h.add
	if h.checked() {
		end, err := h.sumEnd(b)
		if err != nil {
			return nil, err
		}
		if uint16(crc32.ChecksumIEEE(b[2:end])) != binary.LittleEndian.Uint16(b) {
			return nil, errSum15
		}
	}
	return h, nil
}

var errSum15 = fault(ErrFormat, "the checksum of a header does not match")

// checked tells whether the checksum of the header counts. The one of the
// marker is part of the signature, and old archives have wrong ones in their
// authenticity blocks.
func (h *block15) checked() bool {
	return h.kind != head15Mark && h.kind != head15AV && h.kind != head15Sign
}

// sumEnd gives the end of the bytes that the checksum covers. A comment in a
// header is not covered. The names of a Unix owner are, after the header.
func (h *block15) sumEnd(b []byte) (int, error) {
	size := len(h.head)
	end := size
	switch {
	case h.kind == head15Sub:
		if end = size + ownerNames(b); end > len(b) {
			return 0, errShort
		}
		return end, nil
	case h.kind == head15Main && h.flags&main15Comment != 0, h.kind == head15Comment:
		end = 13
	case h.kind == head15File && h.flags&file15Comment != 0:
		if len(b) < 32 {
			return 0, errShort
		}
		end = 32 + int(binary.LittleEndian.Uint16(b[26:]))
		if h.flags&file15Large != 0 {
			end += 8
		}
		if h.flags&file15Salt != 0 {
			end += 8
		}
	}
	return min(end, size), nil
}

// ownerNames gives the size of the names after a header with a Unix owner.
func ownerNames(b []byte) int {
	flags, size := binary.LittleEndian.Uint16(b[3:]), binary.LittleEndian.Uint16(b[5:])
	if b[2] != head15Sub || flags&long15 == 0 || size < 18 || b[11] != 1 || b[12] != 1 {
		return 0
	}
	n := int(binary.LittleEndian.Uint16(b[14:])) + int(binary.LittleEndian.Uint16(b[16:]))
	if int64(n) > int64(binary.LittleEndian.Uint32(b[7:])) {
		return 0
	}
	return n
}

// block reads the header at pos.
func (p *parser15) block(pos int64) (*block15, error) {
	if p.encrypted {
		return p.encryptedBlock(pos)
	}
	left := p.size - pos
	if left < 7 {
		return nil, errShort
	}
	base, err := p.read(pos, 7)
	if err != nil {
		return nil, err
	}
	size := int64(binary.LittleEndian.Uint16(base[5:]))
	if size < 7 {
		return nil, fault(ErrFormat, "a header is too small")
	}
	if size > left {
		return nil, errShort
	}
	head, err := p.read(pos, size)
	if err != nil {
		return nil, err
	}
	if n := ownerNames(padded(head)); n > 0 {
		if size += int64(n); size > left {
			return nil, errShort
		}
		if head, err = p.read(pos, size); err != nil {
			return nil, err
		}
	}
	h, err := parseHead(head)
	if err != nil {
		return nil, err
	}
	h.start = pos
	return h, nil
}

// padded gives b with zeros after it, up to the size that ownerNames reads.
func padded(b []byte) []byte {
	if len(b) >= 18 {
		return b
	}
	return append(b[:len(b):len(b)], make([]byte, 18-len(b))...)
}

// encryptedBlock reads the encrypted header at pos. RAR 3 has no check of the
// password, so a fault in the first header is a wrong password.
func (p *parser15) encryptedBlock(pos int64) (*block15, error) {
	left := p.size - pos
	if left < 24 {
		return nil, errShort
	}
	wrong := func(err error) error {
		if p.first && (errors.Is(err, ErrFormat)) {
			return ErrWrongPassword
		}
		return err
	}
	head, err := p.read(pos, 24)
	if err != nil {
		return nil, err
	}
	salt := (*[8]byte)(head)
	if p.salt != nil {
		salt = p.salt
	}
	cipher, err := p.cache.RAR30([]byte(p.opts.Password), salt)
	if err != nil {
		return nil, cryptError(err)
	}
	if err := cipher.Decrypt(head[8:]); err != nil {
		return nil, cryptError(err)
	}
	size := int64(binary.LittleEndian.Uint16(head[13:]))
	if size < 7 {
		return nil, wrong(fault(ErrFormat, "a header is too small"))
	}
	disk := (size + 15) &^ 15
	if disk > left-8 {
		return nil, wrong(errShort)
	}
	rest, err := p.read(pos+24, disk-16)
	if err != nil {
		return nil, err
	}
	if err := cipher.Decrypt(rest); err != nil {
		return nil, cryptError(err)
	}
	head = append(head[8:], rest...)[:size]
	h, err := parseHead(head)
	if err == nil && p.first && !h.checked() && uint16(crc32.ChecksumIEEE(head[2:])) != binary.LittleEndian.Uint16(head) {
		// A wrong password can give a type whose checksum does not count.
		err = errSum15
	}
	if err != nil {
		return nil, wrong(err)
	}
	h.start = pos
	h.total = 8 + disk + h.add
	p.first = false
	return h, nil
}

// parse reads the headers of the volume.
func (p *parser15) parse() (*volume15, error) {
	mark, err := p.block(0)
	if err != nil {
		return nil, err
	}
	if mark.kind != head15Mark || len(mark.head) != len(sig15) {
		return nil, fault(ErrFormat, "the marker block is not valid")
	}
	main, err := p.block(int64(len(sig15)))
	if err != nil {
		return nil, err
	}
	if main.kind != head15Main {
		return nil, fault(ErrFormat, "the main header is missing")
	}
	if len(main.head) < main15Size {
		return nil, fault(ErrFormat, "the main header is too small")
	}
	if main.flags&main15EncryptVer != 0 && len(main.head) == main15Size {
		return nil, errShort
	}
	v := &volume15{flags: main.flags}
	if main.flags&main15Comment != 0 {
		if end := commentEnd(main.head, main15Size); end > 0 {
			c, err := parseComment(main.head[main15Size:end])
			if err != nil {
				return nil, err
			}
			v.comment = c
		}
	}
	p.encrypted = main.flags&main15Password != 0
	p.first = true
	return v, p.parseBlocks(v, main.start+int64(len(main.head)))
}

// parseBlocks reads the blocks after the main header.
func (p *parser15) parseBlocks(v *volume15, pos int64) error {
	if p.encrypted && pos < p.size && p.opts.Password == "" {
		return fault(ErrPassword, "the headers are encrypted")
	}
	for pos < p.size && !v.hasEnd {
		first := p.encrypted && p.first
		b, err := p.block(pos)
		if errors.Is(err, errShort) && !first {
			cut, cerr := p.cutHeader(v, pos)
			if cerr != nil {
				return cerr
			}
			if !cut {
				return err
			}
			v.cut = true
			return nil
		}
		if err != nil {
			return err
		}
		next := pos + b.total
		switch b.kind {
		case head15File, head15NewSub:
			f, err := parseFile15(b)
			if err != nil {
				return err
			}
			next += int64(f.packed) - b.add
			if next < pos || f.packed > math.MaxInt64 {
				return fault(ErrFormat, "the size of the data overflows")
			}
			f.off = p.sfx + next - int64(f.packed)
			if b.kind == head15File {
				if next > p.size {
					return errShort
				}
				v.files = append(v.files, f)
				break
			}
			if f.name == "RR" {
				v.setRecovery(p.sfx + pos)
			}
			if next > p.size {
				break
			}
			if f.name == "CMT" && v.service == nil {
				v.service = f
				break
			}
			v.keepAfter(f)
			switch f.name {
			case serviceOwner, serviceACL, serviceStream:
				v.addService(f)
			}
		case head15Sub:
			if next <= p.size {
				v.after = append(v.after, after15{files: len(v.files), sub: b, off: p.sfx + next - b.add})
			}
			// RAR 2.0 has no encrypted headers.
			if n := ownerNames(padded(b.head)); n > 0 && !p.encrypted && next <= p.size {
				names, err := p.read(pos+int64(len(b.head)), int64(n))
				if err != nil {
					return err
				}
				v.addService(ownerOf15(b.head, names))
			}
		case head15Comment:
			if next > p.size {
				break
			}
			c, err := parseComment(b.head)
			if err != nil {
				return err
			}
			if v.comment == nil {
				if c.packed, err = p.read(pos+comment15Size, b.total-comment15Size); err != nil {
					return err
				}
				v.comment = c
			}
		case head15Protect:
			v.setRecovery(p.sfx + pos)
			if len(b.head) >= 14 {
				v.protected, v.parity = pos, int64(binary.LittleEndian.Uint16(b.head[12:]))
			}
		case head15End:
			if next <= p.size {
				v.parseEnd(b)
			}
		}
		if next > p.size {
			if !b.checked() {
				return errShort
			}
			// The data of a block that is not a file is cut off. The files
			// before it are whole.
			v.cut = true
			return nil
		}
		pos = next
	}
	return nil
}

func (v *volume15) setRecovery(off int64) {
	if v.recovery == 0 {
		v.recovery = off
	}
}

// addService adds a service that belongs to the file before it.
func (v *volume15) addService(f *file15) {
	v.services = append(v.services, f)
	v.fileOf = append(v.fileOf, len(v.files))
}

func (v *volume15) parseEnd(b *block15) {
	v.hasEnd = true
	v.nextVolume = b.flags&end15NextVolume != 0
	at := 7
	if b.flags&long15 != 0 {
		at += 4
	}
	if b.flags&end15DataCRC != 0 {
		at += 4
	}
	if b.flags&end15VolNumber != 0 && at+2 <= len(b.head) {
		v.numbered, v.number = true, binary.LittleEndian.Uint16(b.head[at:])
	}
}

// cutHeader tells whether the header at pos is cut by the end of the file, and
// is not the header of a file.
func (p *parser15) cutHeader(v *volume15, pos int64) (bool, error) {
	left := p.size - pos
	var rest []byte
	var err error
	if p.encrypted {
		left = min(max(left-8, 0)&^15, 1<<16)
		if left > 0 {
			if rest, err = p.read(pos, 8+left); err != nil {
				return false, err
			}
			cipher, err := p.cache.RAR30([]byte(p.opts.Password), (*[8]byte)(rest))
			if err != nil {
				return false, cryptError(err)
			}
			rest = rest[8:]
			if err := cipher.Decrypt(rest); err != nil {
				return false, cryptError(err)
			}
		}
	} else if rest, err = p.read(pos, min(left, 1<<17)); err != nil {
		return false, err
	}
	if len(rest) < 7 {
		return true, nil
	}
	if int(binary.LittleEndian.Uint16(rest[5:])) <= len(rest) {
		return false, nil
	}
	switch rest[2] {
	case head15File:
		return false, nil
	case head15NewSub:
		at := 32
		if rest[4]&1 != 0 {
			at = 40
		}
		if len(rest) >= at+2 && binary.LittleEndian.Uint16(rest[26:]) == 2 && string(rest[at:at+2]) == "RR" {
			v.setRecovery(p.sfx + pos)
		}
	case head15Protect:
		v.setRecovery(p.sfx + pos)
	case head15Comment, head15End:
	default:
		// The first block of the cipher is whole, so a type that makes no
		// sense there is damage.
		return !p.encrypted, nil
	}
	return true, nil
}

// parseFile15 reads a file header, or the header of a service.
func parseFile15(b *block15) (*file15, error) {
	h := b.head
	if len(h) < 32 {
		return nil, fault(ErrFormat, "a file header is too small")
	}
	if b.flags&long15 == 0 {
		return nil, fault(ErrFormat, "a file header has no size of its data")
	}
	f := &file15{
		block15:  *b,
		packed:   uint64(binary.LittleEndian.Uint32(h[7:])),
		unpacked: uint64(binary.LittleEndian.Uint32(h[11:])),
		host:     h[15],
		crc:      binary.LittleEndian.Uint32(h[16:]),
		mtime:    binary.LittleEndian.Uint32(h[20:]),
		version:  h[24],
		method:   h[25],
		attr:     binary.LittleEndian.Uint32(h[28:]),
	}
	name := int(binary.LittleEndian.Uint16(h[26:]))
	at := 32
	if b.flags&file15Large != 0 {
		if len(h) < at+8 {
			return nil, errShort
		}
		f.packed |= uint64(binary.LittleEndian.Uint32(h[at:])) << 32
		f.unpacked |= uint64(binary.LittleEndian.Uint32(h[at+4:])) << 32
		at += 8
	}
	if at+name > len(h) {
		return nil, fault(ErrFormat, "a file name goes past its header")
	}
	f.name = decodeName15(h[at:at+name], b.flags&file15Unicode != 0)
	at += name
	if b.kind == head15NewSub && (f.name == serviceOwner || f.name == serviceACL || f.name == serviceStream) {
		return f, f.splitService(h[at:])
	}
	if b.flags&file15Salt != 0 {
		if at+8 > len(h) {
			return nil, fault(ErrFormat, "a salt goes past its header")
		}
		f.salt = new([8]byte)
		copy(f.salt[:], h[at:])
		at += 8
	}
	if b.flags&file15Comment != 0 {
		if end := commentEnd(h, at); end > 0 {
			f.comment = h[at:end]
			at = end
		}
	}
	if b.flags&file15ExtTime != 0 {
		f.ext = h[at:]
	}
	return f, nil
}

// decodeName15 decodes the name of a file. After the name in an old code page
// and a zero byte, the name can follow in UTF-16, packed. A name in UTF-16
// that is not good is left out.
func decodeName15(raw []byte, unicode bool) string {
	old, rest, found := strings.Cut(string(raw), "\x00")
	if !unicode || !found {
		return old
	}
	if name, ok := unpackName(old, rest); ok {
		return name
	}
	return old
}

// unpackName decodes a packed name in UTF-16. old is the name before it.
func unpackName(old, enc string) (string, bool) {
	if enc == "" {
		return "", false
	}
	high := uint16(enc[0]) << 8
	enc = enc[1:]
	var units []uint16
	var flags byte
	for left := 0; enc != ""; left -= 2 {
		if left == 0 {
			flags, enc = enc[0], enc[1:]
			left = 8
		}
		mode := flags >> 6
		flags <<= 2
		need := 1
		if mode == 2 {
			need = 2
		}
		if len(enc) < need {
			return "", false
		}
		c := uint16(enc[0])
		switch mode {
		case 0:
			units = append(units, c)
		case 1:
			units = append(units, high|c)
		case 2:
			units = append(units, uint16(enc[1])<<8|c)
		case 3:
			// A run of the old name, with a correction of each byte.
			var add byte
			var top uint16
			if c&0x80 != 0 {
				if len(enc) < 2 {
					return "", false
				}
				add, top = enc[1], high
				need = 2
			}
			for range int(c&0x7f) + 2 {
				if len(units) >= len(old) {
					return "", false
				}
				units = append(units, top|uint16(old[len(units)]+add))
			}
		}
		enc = enc[need:]
	}
	if len(units) == 0 || len(old) > 3*len(units) {
		return "", false
	}
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u < 0x20 {
			return "", false
		}
		if utf16.IsSurrogate(rune(u)) {
			if i++; i >= len(units) || utf16.DecodeRune(rune(u), rune(units[i])) == '\uFFFD' {
				return "", false
			}
		}
	}
	return string(utf16.Decode(units)), true
}

// comment15 is a comment block of RAR 1.5 to 2.9.
type comment15 struct {
	size    int
	version byte
	method  byte
	sum     uint16
	packed  []byte
}

// commentEnd gives the end of the comment block at start in a header, or 0 if
// none is there. Old programs passed over what they could not read here.
func commentEnd(h []byte, start int) int {
	if start+comment15Size > len(h) {
		return 0
	}
	size := int(binary.LittleEndian.Uint16(h[start+5:]))
	if h[start+2] != head15Comment || size < comment15Size || start+size > len(h) {
		return 0
	}
	return start + size
}

// parseComment reads a comment block that a header holds. The caller sets
// packed if the comment is after the header.
func parseComment(b []byte) (*comment15, error) {
	h, err := parseHead(b)
	if err != nil {
		return nil, err
	}
	if len(h.head) < comment15Size {
		return nil, fault(ErrFormat, "the header of a comment is too small")
	}
	return &comment15{
		size:    int(binary.LittleEndian.Uint16(b[7:])),
		version: b[9],
		method:  b[10],
		sum:     binary.LittleEndian.Uint16(b[11:]),
		packed:  h.head[comment15Size:],
	}, nil
}

// dosTime converts a time of MS-DOS, which is in the time zone of the system.
// It gives the zero time if t is not a time.
func dosTime(t uint32) time.Time {
	year, month, day := 1980+int(t>>25), int(t>>21&15), int(t>>16&31)
	hour, minute, second := int(t>>11&31), int(t>>5&63), int(t&31)*2
	if month == 0 || month > 12 || day == 0 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}
	}
	return time.Date(year, time.Month(month), day, hour, minute, second, 0, time.Local)
}

// times15 gives the times of a file: modified, created and accessed. The
// record of the fractions counts for the last two only if all of it is good.
func (f *file15) times15() [3]time.Time {
	var times [3]time.Time
	base := dosTime(f.mtime)
	times[0] = base
	b := f.ext
	if len(b) < 2 {
		return times
	}
	flags := binary.LittleEndian.Uint16(b)
	b = b[2:]
	good := true
	var all [4]time.Time
	for i := range all {
		mode := flags >> (12 - 4*i) & 15
		if mode&8 == 0 {
			continue
		}
		t := base
		if i > 0 {
			if len(b) < 4 {
				return times
			}
			t = dosTime(binary.LittleEndian.Uint32(b))
			b = b[4:]
		}
		n := int(mode & 3)
		if len(b) < n {
			return times
		}
		ticks := uint32(0)
		for _, c := range b[:n] {
			ticks = uint32(c)<<16 | ticks>>8
		}
		b = b[n:]
		if !t.IsZero() {
			t = t.Add(time.Duration(ticks) * 100)
			if mode&4 != 0 {
				t = t.Add(time.Second)
			}
		}
		if i < 3 && t.IsZero() || ticks >= 10_000_000 {
			good = false
		}
		all[i] = t
		if i == 0 {
			times[0] = t
		}
	}
	if good && len(b) == 0 {
		times[1], times[2] = all[1], all[2]
	}
	return times
}
