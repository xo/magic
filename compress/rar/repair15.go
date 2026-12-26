// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates the repair of src/rar15_40.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74), and changes it: see
// repair.go.

package rar

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"slices"

	"github.com/xo/magic/compress/rar/internal/recovery"
)

func (p *repairer) parser15(r io.ReaderAt, size, start int64) *parser15 {
	return &parser15{source: source{r: r, sfx: start, size: size - start}, opts: &p.opts, cache: &p.cache}
}

// repair15 repairs an archive of RAR 1.5 to 4 that starts at an offset.
func (p *repairer) repair15(start int64) (*image, error) {
	x := p.parser15(p.r, p.size, start)
	v, err := x.parse()
	if err != nil && !ownError(err) || errors.Is(err, ErrPassword) {
		return nil, err
	}
	if errors.Is(err, ErrWrongPassword) {
		// The first header can be damaged instead. Then another one is good.
		salts, e := p.unlock15(x)
		if e != nil {
			return nil, e
		}
		if len(salts) == 0 {
			return nil, err
		}
	}
	readable := err == nil
	clean := readable && !v.cut
	if v != nil {
		p.report.Format = v.format()
	}
	var places []int64
	sure := false
	if v != nil && v.recovery > 0 {
		// Where data moved, any byte can look like the header of a record that
		// the end of the file cuts off. Then the record can be elsewhere.
		_, err := x.block(v.recovery - x.sfx)
		if err != nil && !ownError(err) {
			return nil, err
		}
		sure = err == nil
	}
	if !sure && !clean {
		if places, err = p.findRecords15(x); err != nil {
			return nil, err
		}
	}
	if v != nil && v.recovery > 0 {
		places = append(places, v.recovery)
	}
	var partial *image
	var found int64
	for _, at := range places {
		out, missing, e := p.apply15(x, start, at)
		if e == nil && missing == 0 {
			p.report.RecordError = nil
			p.report.Verified = true
			return out, nil
		}
		if e == nil {
			e = repairError(recovery.ErrDamage)
		} else if !repairFault(e) {
			return nil, e
		}
		if p.report.RecordError == nil && !errors.Is(e, errNotOurs) {
			p.report.RecordError = e
		}
		if partial == nil && p.found > 0 {
			partial, found = out, p.found
		}
	}
	p.found = found
	return p.choose(partial, start, clean, p.rebuild15)
}

// findRecords15 looks for the headers of recovery records, and gives the last
// ones. An archive that holds others has its own record at its end. If the
// headers are encrypted, x can read them after the call.
func (p *repairer) findRecords15(x *parser15) ([]int64, error) {
	var found []int64
	var err error
	if !x.encrypted {
		if found, err = p.findMarks15(x); err != nil {
			return nil, err
		}
	}
	if len(found) == 0 && p.opts.Password != "" {
		if found, err = p.findSealed15(x); err != nil {
			return nil, err
		}
	}
	var last []int64
	for i := len(found) - 1; i >= 0 && len(last) < maxRecords; i-- {
		last = append(last, found[i])
	}
	return last, nil
}

// findMarks15 looks for the headers of recovery records by their marks.
func (p *repairer) findMarks15(x *parser15) ([]int64, error) {
	var found []int64
	const mark, before = "Protect", 50 // The most of a header before the mark.
	var w window
	for at := int64(0); at < x.size; {
		b, err := w.load(&x.source, at, repairBuffer)
		if err != nil {
			return nil, err
		}
		i := bytes.Index(b, []byte(mark))
		if i < 0 {
			at += max(int64(len(b)-len(mark)+1), 1)
			if len(b) < repairBuffer && at+int64(len(mark)) > x.size {
				break
			}
			continue
		}
		at += int64(i)
		for pos := max(at-before, 0); pos <= at-18; pos++ {
			b, err := x.block(pos)
			if err == nil && (b.kind == head15Protect || b.kind == head15NewSub) {
				found = append(found, x.sfx+pos)
				break
			}
			if err != nil && !ownError(err) {
				return nil, err
			}
		}
		at++
	}
	return found, nil
}

// findSealed15 looks for the encrypted headers of recovery records.
func (p *repairer) findSealed15(x *parser15) ([]int64, error) {
	salts, err := p.unlock15(x)
	if err != nil {
		return nil, err
	}
	var found []int64
	c := &scanner15{p: x, budget: maxScan(x.size), salts: salts}
	for pos := int64(0); len(salts) > 0; pos++ {
		b, err := c.next(pos, false)
		if err != nil {
			return nil, err
		}
		if b == nil {
			break
		}
		pos = b.start
		if f, err := parseFile15(b); err == nil && b.kind == head15NewSub && f.name == "RR" {
			found = append(found, x.sfx+pos)
		}
	}
	return found, nil
}

// unlock15 gives the salts that open encrypted headers of an archive with the
// password, or none. The parser reads such headers after that. RAR puts one salt
// before each header of an archive. If the first header is damaged, the salt of
// the end header is the same one.
func (p *repairer) unlock15(x *parser15) ([][8]byte, error) {
	y := *x
	y.encrypted, y.first = true, false
	var salts [][8]byte
	for _, at := range []int64{int64(len(sig15)) + main15Size, x.size - 24} {
		if at < 0 || at+24 > x.size {
			continue
		}
		b, err := x.read(at, 8)
		if err != nil {
			return nil, err
		}
		salt := [8]byte(b)
		if slices.Contains(salts, salt) {
			continue
		}
		c := &scanner15{p: &y, budget: maxScan(x.size), salts: [][8]byte{salt}}
		h, err := c.check(at, true) // The end header counts too.
		if h == nil && err == nil {
			h, err = c.next(0, false)
		}
		if err != nil && !repairFault(err) {
			return nil, err
		}
		if h != nil {
			salts = append(salts, salt)
		}
	}
	if len(salts) > 0 {
		x.encrypted, x.first = true, false
	}
	return salts, nil
}

// sectorRecord reads the recovery record whose header is at an offset of the file.
func (p *repairer) sectorRecord(x *parser15, at int64) (*recovery.SectorRecord, error) {
	b, err := x.block(at - x.sfx)
	if err != nil {
		return nil, err
	}
	stored := func(off, size int64) recovery.Volume {
		size = max(min(size, p.size-off), 0)
		return recovery.Volume{R: io.NewSectionReader(p.r, off, size), Size: size}
	}
	if b.kind == head15Protect {
		rec, err := recovery.ParseProtect(b.head, b.start, b.add)
		if err != nil {
			return nil, repairError(err)
		}
		rec.Data = stored(at+b.total-b.add, b.add)
		return rec, nil
	}
	f, err := parseFile15(b)
	if err != nil {
		return nil, err
	}
	name := int(binary.LittleEndian.Uint16(b.head[26:])) + 32
	if b.flags&file15Large != 0 {
		name += 8
	}
	if f.encrypted() {
		return nil, fault(ErrUnsupported, "the recovery record is encrypted")
	}
	// Data that moved can make a record larger than what is left of the archive,
	// but not by much. This bounds the memory of a packed record.
	if f.packed > 1<<62 || f.unpacked > uint64(4*min(p.size, 1<<60))+1<<16 {
		return nil, fault(ErrRepair, "the recovery record is too large")
	}
	rec, err := recovery.ParseService(b.head[name:], b.start, int64(f.unpacked))
	if err != nil {
		return nil, repairError(err)
	}
	f.off = at + b.total - b.add
	if f.stored() {
		rec.Data = stored(f.off, int64(f.packed))
		return rec, nil
	}
	c := &coder15{r: &Reader{opts: p.opts}, first: f, last: f, known: f, alone: true}
	st, err := c.open(&File{r: c.r, parts: []part{{r: p.r, off: f.off, size: int64(f.packed)}}, coder: c}, new(session))
	if err != nil {
		return nil, err
	}
	// The checksum of a record starts from another value than that of a file. The
	// tags of the sectors tell whether they are good.
	data, err := io.ReadAll(io.LimitReader(st, int64(f.unpacked)))
	if err != nil && !errors.Is(err, ErrChecksum) {
		return nil, err //nolint:wrapcheck // the error of the decoder or the reader, as it is
	}
	rec.Data = recovery.Volume{R: bytes.NewReader(data), Size: int64(len(data))}
	return rec, nil
}

// locate15 looks for the sectors of the record whose header is at an offset of
// the file. The first one is where the archive of the parser starts. It gives the
// place of the header after that too.
func (p *repairer) locate15(x *parser15, at int64) (*recovery.Sectors, int64, error) {
	rec, err := p.sectorRecord(x, at)
	if err != nil {
		return nil, 0, err
	}
	s, err := rec.Locate(io.NewSectionReader(p.r, x.sfx, p.size-x.sfx), p.size-x.sfx)
	if err != nil {
		return nil, 0, repairError(err)
	}
	return s, rec.Header, nil
}

// apply15 repairs an archive with the record at an offset of the file. It gives
// the number of sectors that stay damaged.
func (p *repairer) apply15(x *parser15, start, at int64) (*image, int64, error) {
	s, header, err := p.locate15(x, at)
	if err != nil {
		return nil, 0, err
	}
	// The record protects a program before the archive too, but not what else was
	// put there.
	base := start
	if start > 0 {
		y := p.parser15(p.r, p.size, 0)
		y.encrypted = x.encrypted
		whole, at, err := p.locate15(y, at)
		if err != nil && !repairFault(err) {
			return nil, 0, err
		}
		if err == nil && cmp.Or(cmp.Compare(whole.Missing(), s.Missing()), cmp.Compare(whole.Moved, s.Moved)) < 0 {
			s, header, base = whole, at, 0
		}
	}
	if s.Origin() > 0 {
		if p.unsure {
			return nil, 0, errNotOurs
		}
		// The record can be of an archive that is stored in this one.
		b, err := p.parser15(p.r, p.size, start).block(int64(len(sig15)))
		if err == nil && b.kind == head15Main && b.flags&main15Protect == 0 {
			return nil, 0, errNotOurs
		}
		if err != nil && !ownError(err) {
			return nil, 0, err
		}
	}
	if err := s.Solve(p.scratch.alloc); err != nil {
		return nil, 0, repairError(err)
	}
	p.report.Damaged = s.Damaged
	p.found = s.Damaged - s.Missing()
	out, good, err := p.sectorImage(s, base, header)
	if err == nil && !good && s.Short > 0 {
		// Bytes came in or went missing in the last sectors, so the header of the
		// record does not tell where they ended.
		size := s.Size
		s.Size = s.Short
		var other *image
		if other, good, err = p.sectorImage(s, base, header); good {
			out = other
		} else {
			s.Size = size
		}
	}
	switch {
	case err != nil:
		return nil, 0, err
	case s.Missing() > 0:
		return out, s.Missing(), nil
	case !good:
		return nil, 0, fault(ErrRepair, "the recovery record does not fit the archive")
	}
	p.report.Repaired = s.Damaged
	return out, 0, nil
}

// sectorImage makes the archive from its sectors and what is after them, and
// tells whether its headers are good up to the recovery record.
func (p *repairer) sectorImage(s *recovery.Sectors, start, header int64) (*image, bool, error) {
	out := new(image)
	out.addInput(p.r, 0, start)
	out.add(s, 0, s.Size)
	if s.Size%recovery.Sector == 0 {
		// Some records leave out a last sector that is not whole.
		out.addInput(p.r, start+s.End(), header-s.End())
	}
	at := out.size
	out.addInput(p.r, start+header, p.size-start-header)
	r, err := p.open(out)
	if err != nil {
		if ownError(err) {
			err = nil
		}
		return out, false, err
	}
	p.report.Format = r.Format
	return out, r.RecoveryOffset == at, nil
}

// scanner15 looks for the headers of files of RAR 1.5 to 4 at every offset.
type scanner15 struct {
	p      *parser15
	budget int64
	window
	// salts are the salts to look for, if the headers are encrypted. last is the
	// last place that had one of them and held no header.
	salts [][8]byte
	last  [24]byte
}

// next gives the first good header of a file or a service from an offset on, or
// nil. If aligned is true, a good header of any type at that offset counts.
func (s *scanner15) next(pos int64, aligned bool) (*block15, error) {
	for ; pos < s.p.size; pos, aligned = pos+1, false {
		b, err := s.check(pos, aligned)
		if b != nil || err != nil {
			return b, err
		}
	}
	return nil, nil
}

// check gives the header at an offset, or nil if none is good there.
func (s *scanner15) check(pos int64, aligned bool) (*block15, error) {
	if s.p.encrypted {
		return s.checkSealed(pos, aligned)
	}
	head, err := s.load(&s.p.source, pos, 32)
	if err != nil {
		return nil, err
	}
	if len(head) < 7 {
		return nil, nil
	}
	size := int64(binary.LittleEndian.Uint16(head[5:]))
	if size < 7 || pos+size > s.p.size {
		return nil, nil
	}
	likely := len(head) == 32 && likely15(head, size)
	if !likely && !(aligned && head[2] > head15Mark && head[2] <= head15End) {
		return nil, nil
	}
	if s.budget -= size; s.budget < 0 {
		return nil, fault(ErrRepair, "too much data looks like a header")
	}
	b, err := s.p.block(pos)
	if err == nil && likely {
		_, err = parseFile15(b)
	}
	if err == nil && (likely || b.checked()) {
		return b, nil
	}
	if err != nil && !ownError(err) {
		return nil, err
	}
	return nil, nil
}

// likely15 looks at the first 32 bytes of a header of some size, and tells
// whether it can be the header of a file or a service. The checksum of a header
// has only 16 bits. The versions of the packers go up to 36.
func likely15(head []byte, size int64) bool {
	if size < 32 || head[2] != head15File && head[2] != head15NewSub || head[4]&(long15>>8) == 0 ||
		head[24] > 50 || head[25] < 0x30 || head[25] > 0x35 {
		return false
	}
	name := int64(binary.LittleEndian.Uint16(head[26:]))
	return name != 0 && 32+name <= size
}

// checkSealed gives the encrypted header at an offset, or nil if none is good
// there. If aligned is true, the header can have another salt, or a damaged one.
func (s *scanner15) checkSealed(pos int64, aligned bool) (*block15, error) {
	raw, err := s.load(&s.p.source, pos, 24)
	if err != nil {
		return nil, err
	}
	if len(raw) < 24 {
		return nil, nil
	}
	start := [24]byte(raw)
	own := [8]byte(raw)
	salts := []([8]byte){own}
	if known := slices.Contains(s.salts, own); aligned && !known {
		salts = append(salts, s.salts...)
	} else if !aligned && (!known || start == s.last) {
		return nil, nil
	}
	for _, salt := range salts {
		b, err := s.open(pos, start, &salt, aligned)
		if b != nil || err != nil {
			return b, err
		}
	}
	s.last = start
	return nil, nil
}

// open gives the header at an offset with a salt, or nil if it is not good. start
// holds its first bytes.
func (s *scanner15) open(pos int64, start [24]byte, salt *[8]byte, aligned bool) (*block15, error) {
	cipher, err := s.p.cache.RAR30([]byte(s.p.opts.Password), salt)
	if err != nil {
		return nil, cryptError(err)
	}
	head := start[8:]
	if err := cipher.Decrypt(head); err != nil {
		return nil, cryptError(err)
	}
	size := int64(binary.LittleEndian.Uint16(head[5:]))
	file := head[2] == head15File || head[2] == head15NewSub
	if size < 7 || pos+8+size > s.p.size || !file && !(aligned && head[2] > head15Mark && head[2] <= head15End) {
		return nil, nil
	}
	if s.budget -= size; s.budget < 0 {
		return nil, fault(ErrRepair, "too much data looks like a header")
	}
	s.p.salt = salt
	b, err := s.p.block(pos)
	s.p.salt = nil
	if err == nil && file {
		_, err = parseFile15(b)
	}
	if err != nil {
		if ownError(err) {
			err = nil
		}
		return nil, err
	}
	if !b.checked() || file && !likely15(b.head, int64(len(b.head))) {
		return nil, nil
	}
	return b, nil
}

// after gives the offset to go on from after a block whose data starts and ends
// at two offsets, as scanner50.after does.
func (s *scanner15) after(off, next int64) (int64, error) {
	if off == next || next == s.p.size {
		return next, nil
	}
	if next < s.p.size {
		if n, err := s.check(next, true); n != nil || err != nil {
			return next, err
		}
	}
	n, err := s.next(off, false)
	if n == nil || err != nil || n.start >= next {
		return next, err
	}
	nested, err := hasSignature(s.p.r, s.p.sfx+off, s.p.sfx+n.start)
	if nested || err != nil {
		return next, err
	}
	return n.start, nil
}

// rebuild15 makes an archive from the good headers of another, which starts at an
// offset. As rar does, it keeps the files alone, without comments, without an end
// header, and with their times in whole seconds. rar makes no such archive if the
// headers are encrypted. Here they stay encrypted, with the salt that they had.
func (p *repairer) rebuild15(in *image, start int64) (*image, error) {
	x := p.parser15(in, in.size, start)
	c := &scanner15{p: x, budget: maxScan(in.size)}
	out := new(image)
	out.addInput(in, 0, start)
	flags := uint16(0)
	b, err := x.block(int64(len(sig15)))
	if err != nil && !ownError(err) {
		return nil, err
	}
	pos := int64(len(sig15))
	whole := err == nil && b.kind == head15Main && len(b.head) >= main15Size
	if whole {
		x.encrypted = b.flags&main15Password != 0
		flags = b.flags &^ (main15Comment | main15EncryptVer)
		pos += int64(len(b.head))
	}
	// If the main header is damaged, only the other headers can tell whether they
	// are encrypted.
	var crypt crypter15
	if x.encrypted || !whole && p.opts.Password != "" {
		if c.salts, err = p.unlock15(x); err != nil {
			return nil, err
		}
		if len(c.salts) == 0 && x.encrypted {
			return nil, fault(ErrRepair, "no encrypted header is good")
		}
	}
	if x.encrypted {
		if !whole {
			pos += main15Size
		}
		flags |= main15Password
		crypt.headerSalt = c.salts[0]
		if crypt.header, err = p.cache.RAR30([]byte(p.opts.Password), &crypt.headerSalt); err != nil {
			return nil, cryptError(err)
		}
	}
	out.addBytes(append([]byte(sig15), mainHeader15(flags)...))
	files := false
	for {
		b, err := c.next(pos, true)
		if err != nil {
			return nil, err
		}
		if b == nil {
			break
		}
		next := b.start + b.total
		var f *file15
		if b.kind == head15File || b.kind == head15NewSub {
			if f, err = parseFile15(b); err != nil {
				return nil, err
			}
			size := int64(min(f.packed, 1<<62))
			next += size - b.add
			f.off = start + next - size
		}
		if b.kind == head15Protect || f != nil && b.kind == head15NewSub && f.name == "RR" {
			p.report.RecordLost = true
		}
		if pos, err = c.after(b.start+b.total-b.add, next); err != nil {
			return nil, err
		}
		if next > x.size {
			continue // The data is cut off.
		}
		if b.kind == head15File {
			files = true
			head, err := crypt.seal(plainHeader15(f))
			if err != nil {
				return nil, cryptError(err)
			}
			out.addBytes(head)
			out.addInput(in, f.off, int64(f.packed))
		}
	}
	if !files {
		return nil, fault(ErrRepair, "no file has a good header")
	}
	r, err := p.open(out)
	if err != nil {
		if repairFault(err) {
			err = &faultError{kind: ErrRepair, err: err}
		}
		return nil, err
	}
	p.report.Format = r.Format
	return out, nil
}

// plainHeader15 gives the header of a file without its comment and without the
// fractions of its times, and with a backslash between the parts of its name.
func plainHeader15(f *file15) []byte {
	name := 32
	if f.flags&file15Large != 0 {
		name += 8
	}
	size := int(binary.LittleEndian.Uint16(f.head[26:]))
	end := name + size
	if f.flags&file15Salt != 0 {
		end += 8
	}
	b := bytes.Clone(f.head[:end])
	binary.LittleEndian.PutUint16(b[3:], f.flags&^(file15Comment|file15ExtTime))
	binary.LittleEndian.PutUint16(b[5:], uint16(end))
	old, _, _ := bytes.Cut(b[name:name+size], []byte{0})
	for i, c := range old {
		if c == '/' {
			old[i] = '\\'
		}
	}
	sum15(b, len(b))
	return b
}
