// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates the repair of src/rar50.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74), and changes it: see
// repair.go.

package rar

import (
	"bytes"
	"crypto/rand"
	"errors"
	"hash/crc32"
	"io"

	"github.com/xo/magic/compress/rar/internal/recovery"
)

func (p *repairer) parser50(r io.ReaderAt, size, start int64) *parser50 {
	return &parser50{source: source{r: r, sfx: start, size: size - start}, opts: &p.opts, cache: &p.cache}
}

// repair50 repairs an archive of RAR 5 that starts at an offset.
func (p *repairer) repair50(start int64) (*image, error) {
	v, err := p.parser50(p.r, p.size, start).parse()
	if err != nil && !ownError(err) || errors.Is(err, ErrWrongPassword) {
		return nil, err
	}
	// Without the password, a record can still repair the data.
	blind := errors.Is(err, ErrPassword)
	clean := err == nil && !v.cut
	recorded := false
	if clean {
		for _, s := range v.services {
			recorded = recorded || s.name == "RR"
		}
	}
	var partial *image
	var found int64
	if !clean || recorded {
		records, e := recovery.FindRecords(p.r, 0, p.size)
		if e != nil {
			return nil, e //nolint:wrapcheck // the error of the reader, as it is
		}
		for _, rec := range records[:min(len(records), maxRecords)] {
			if clean && rec.Start < v.recovery {
				continue // It is of an archive in this one.
			}
			a := applied50{repairer: p, rec: rec, start: start, blind: blind}
			p.report.RecordLost = false
			out, e := a.apply()
			if e == nil {
				p.report.RecordError = nil
				p.report.Verified = true
				return out, nil
			}
			if !repairFault(e) {
				return nil, e
			}
			if p.report.RecordError == nil && !errors.Is(e, errNotOurs) {
				p.report.RecordError = e
			}
			if partial == nil && a.partial != nil {
				partial, found = a.partial, p.found
			}
		}
		if recorded && p.report.RecordError == nil {
			p.report.RecordError = fault(ErrRepair, "the recovery record has no good part")
		}
	}
	if blind {
		if p.report.RecordError != nil {
			return nil, p.report.RecordError
		}
		return nil, err
	}
	p.report.RecordLost, p.found = false, found
	return p.choose(partial, start, clean, p.rebuild50)
}

// errNotOurs reports a recovery record of an archive that is stored in this one.
var errNotOurs = fault(ErrRepair, "the recovery record is of another archive")

// applied50 is a recovery record in use.
type applied50 struct {
	*repairer
	rec   *recovery.Record
	start int64 // Where the archive starts.
	blind bool  // The headers are encrypted, and there is no password.
	// partial is the archive with the data that was found, if the record did
	// not suffice and some data had moved.
	partial *image
}

// apply repairs the archive with the record.
func (p *applied50) apply() (*image, error) {
	// The record of rar protects the program before the archive too. The one of
	// rars, and of a program that was put before a whole archive, does not.
	rec := p.rec
	base := int64(0)
	if rec.Start >= p.start+rec.Protected {
		base = p.start
	}
	s, err := rec.Locate(p.r, p.size, base)
	if err != nil {
		return nil, repairError(err)
	}
	if err := p.checkOwner(s, base); err != nil {
		return nil, err
	}
	p.report.Damaged = s.Damaged
	if err := s.Solve(p.scratch.alloc); err != nil {
		p.found = s.Moved
		if s.Moved > 0 {
			p.partial = new(image)
			p.partial.addInput(p.r, 0, p.before(s, base))
			p.partial.add(s, 0, s.Size)
			p.partial.addInput(p.r, s.End(), p.size-s.End())
		}
		return nil, repairError(err)
	}

	out := new(image)
	out.addInput(p.r, 0, p.before(s, base))
	out.add(s, 0, s.Size)
	format, start, err := findArchive(out, out.size)
	if err != nil {
		return nil, err
	}
	if format != RAR50 {
		return nil, errNotOurs
	}
	x := p.parser50(p.r, p.size, 0)
	first, err := p.parser50(out, out.size, start).block(int64(len(sig50)))
	if err != nil {
		return nil, err
	}
	if first.kind == head50Crypt && !p.blind {
		if x.keys, err = x.headerKeys(first); err != nil {
			return nil, err
		}
	}
	if err := p.addRecord(out, s, x); err != nil {
		return nil, err
	}
	if err := p.addEnd(out, start, x); err != nil {
		return nil, err
	}
	if p.blind {
		p.report.Repaired = s.Damaged
		return out, nil
	}
	// The record says that all is good, so an archive that does not parse is not
	// the one that it is for.
	r, err := p.open(out)
	if err != nil {
		return nil, err
	}
	if r.Truncated {
		return nil, errNotOurs
	}
	p.report.Repaired = s.Damaged
	return out, nil
}

// checkOwner refuses the record of an archive that is stored in this one. This
// archive then has no record, and its main header says so.
func (p *applied50) checkOwner(s *recovery.Shards, base int64) error {
	if at := s.Origin(); at < 0 || at == base || at == p.start {
		return nil
	}
	if p.unsure {
		return errNotOurs
	}
	b, err := p.parser50(p.r, p.size, p.start).block(int64(len(sig50)))
	if err != nil {
		if ownError(err) {
			return nil
		}
		return err
	}
	var v volume50
	if b.kind == head50Main && v.parseMain(b) == nil && v.flags&main50Recovery == 0 {
		return errNotOurs
	}
	return nil
}

// before gives the size of the program before the protected data.
func (p *applied50) before(s *recovery.Shards, base int64) int64 {
	if at := s.Start(); at >= 0 {
		return at
	}
	if at := s.Origin(); at == p.start || at == base {
		return at
	}
	return 0
}

// addRecord adds the recovery record. If its header is damaged, the record is
// left out, as rar does.
func (p *applied50) addRecord(out *image, s *recovery.Shards, x *parser50) error {
	rec := p.rec
	if p.blind {
		// Nothing can be told of the header, so it must be where it was.
		if s.Moved > 0 || !rec.InPlace(p.size) {
			return fault(ErrPassword, "the headers are encrypted")
		}
		out.addInput(p.r, s.End(), rec.End-s.End())
		return nil
	}
	head, err := p.recordHeader(x, s.End(), rec.Start)
	if err != nil {
		return err
	}
	if head == nil {
		p.report.RecordLost = true
		return nil
	}
	size := head.off - head.start
	if rec.InPlace(p.size) && rec.Start == head.off {
		out.addInput(p.r, head.start, size+head.size)
		return nil
	}
	if rec.CanRewrite(p.size) {
		// The last data shard can take in one byte of the header.
		body := new(image)
		body.add(s, 0, s.Size)
		body.addInput(p.r, head.start, size)
		store, err := p.scratch.alloc(head.size)
		if err != nil {
			return err
		}
		o := recovery.EncodeOptions{Memory: max(p.scratch.store.free, 1)}
		if parity := rec.Plan.RecoveryShards * rec.Plan.GroupSize; parity > o.Memory {
			if o.Scratch, err = p.scratch.alloc(parity); err != nil {
				return err
			}
		}
		sum := crc32.NewIEEE()
		data := io.NewOffsetWriter(store, 0)
		if err := rec.Rewrite(io.MultiWriter(data, sum), body, o); err != nil {
			return repairError(err)
		}
		if n, _ := data.Seek(0, io.SeekCurrent); n == head.size && (!head.hasCRC() || sum.Sum32() == head.crc) {
			out.addInput(p.r, head.start, size)
			out.add(store, 0, n)
			return nil
		}
	}
	p.report.RecordLost = true
	return nil
}

// recordHeader finds the header of the recovery record. It is after the
// protected data, and before the first chunk. It gives nil if it is damaged.
func (p *applied50) recordHeader(x *parser50, end, chunks int64) (*file50, error) {
	const longest = 256
	at := func(pos int64) (*file50, error) {
		if pos < 0 {
			return nil, nil
		}
		b, err := x.block(pos)
		if err == nil && b.kind == head50Service {
			var f *file50
			if f, err = parseFile(b); err == nil && f.name == "RR" {
				return f, nil
			}
		}
		if err != nil && !ownError(err) {
			return nil, err
		}
		return nil, nil
	}
	if f, err := at(end); f != nil || err != nil {
		return f, err
	}
	for size := int64(8); size <= longest; size++ {
		if f, err := at(chunks - size); err != nil || f != nil && f.off == chunks {
			return f, err
		}
	}
	return nil, nil
}

// addEnd adds the end header, and makes it again if it is damaged or cut off.
func (p *applied50) addEnd(out *image, start int64, x *parser50) error {
	end := p.rec.End
	left := p.size - end
	if p.blind {
		if left < 32 {
			return fault(ErrPassword, "the headers are encrypted")
		}
		out.addInput(p.r, end, left)
		return nil
	}
	if left > 0 {
		b, err := x.block(end)
		if err == nil {
			out.addInput(p.r, b.start, left)
			return nil
		}
		if !ownError(err) {
			return err
		}
	}
	// Bytes can be missing from the last chunks, or be in front of the header.
	if x.keys == nil {
		c := &scanner50{p: x, budget: maxScan(p.size)}
		for pos := p.rec.LastGood(); ; {
			b, err := c.next(pos)
			if err != nil {
				return err
			}
			if b == nil {
				break
			}
			if b.kind == head50End {
				out.addInput(p.r, b.start, p.size-b.start)
				return nil
			}
			pos = b.start + 1
		}
	}
	v, err := p.parser50(out, out.size, start).parse()
	if err != nil {
		return err
	}
	tail := make([]byte, max(min(left, 32), 0))
	if err := readFull(p.r, tail, end); len(tail) > 0 && err != nil {
		return err
	}
	b, err := endHeader50(v, x.keys, tail)
	if err != nil {
		return err
	}
	out.addBytes(b)
	return nil
}

// goesOn tells whether the last file continues in another volume.
func (v *volume50) goesOn() bool {
	return len(v.files) > 0 && v.files[len(v.files)-1].splitAfter()
}

// endHeader50 makes the end header of an archive. The tail is what is left of the
// old one, and tells the flags that it had, if it can.
func endHeader50(v *volume50, keys *keys50, tail []byte) ([]byte, error) {
	skip, next := uint64(0), uint64(0)
	if v.goesOn() {
		next = end50NextVolume
	}
	for _, s := range v.services {
		skip = s.flags & hfl50SkipUnknown
	}
	var crypt *crypter50
	if keys != nil {
		// What is left of an initialization vector is used again.
		crypt = &crypter50{keys: keys.Keys50, headers: true, random: func(iv []byte) {
			_, _ = rand.Read(iv) // It never fails.
			if len(tail) >= len(iv) {
				copy(iv, tail)
			}
		}}
	}
	var first []byte
	for i := range uint64(4) {
		h := &header50{kind: head50End, flags: skip ^ i>>1*hfl50SkipUnknown, specific: appendVint(nil, next^i&1)}
		b, err := crypt.seal(h)
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(b, tail) {
			return b, nil
		}
		if first == nil {
			first = b
		}
	}
	return first, nil
}

// scanner50 looks for headers of RAR 5 at every offset.
type scanner50 struct {
	p *parser50
	// budget is the bytes of headers that can be checked, so that made-up ones
	// inside each other do not take quadratic time.
	budget int64
	window
}

// maxScan gives the budget to scan size bytes, as rars has it.
func maxScan(size int64) int64 { return min(size, 1<<60)*4 + 4<<20 }

// window reads a source ahead of a scan.
type window struct {
	buf []byte
	at  int64
}

// load gives n bytes at an offset, or fewer at the end. They are good until the
// next call.
func (w *window) load(s *source, at, n int64) ([]byte, error) {
	if at < w.at || min(at+n, s.size) > w.at+int64(len(w.buf)) {
		b, err := s.read(at, max(min(repairBuffer, s.size-at), 0))
		if err != nil {
			return nil, err
		}
		w.buf, w.at = b, at
	}
	b := w.buf[at-w.at:]
	return b[:min(n, int64(len(b)))], nil
}

// next gives the first good header from an offset on, or nil.
func (s *scanner50) next(pos int64) (*block50, error) {
	for ; pos < s.p.size; pos++ {
		b, err := s.check(pos)
		if b != nil || err != nil {
			return b, err
		}
	}
	return nil, nil
}

// check gives the header at an offset, or nil if none is good there.
func (s *scanner50) check(pos int64) (*block50, error) {
	sealed, most := int64(0), int64(likelySize)
	if s.p.keys != nil {
		sealed, most = 16, 32 // Only the first bytes, because most offsets hold nothing.
	}
	head, err := s.load(&s.p.source, pos, most)
	if err != nil {
		return nil, err
	}
	if sealed != 0 {
		if len(head) < 32 {
			return nil, nil
		}
		if head, err = s.p.keys.decryptHeader(bytes.Clone(head)); err != nil {
			return nil, err
		}
	}
	if len(head) < 7 {
		return nil, nil
	}
	size, n, err := readVint(head[4:])
	if err != nil || n > 3 || size < 2 || pos+sealed+4+int64(n)+int64(size) > s.p.size {
		return nil, nil //nolint:nilerr // there is no header here
	}
	if !likely50(head[4+n:], int64(size)) {
		return nil, nil
	}
	if sealed != 0 && size > 16 {
		if head, err = s.load(&s.p.source, pos, 16+likelySize); err != nil {
			return nil, err
		}
		if head, err = s.p.keys.decryptHeader(bytes.Clone(head[:len(head)&^15])); err != nil {
			return nil, err
		}
		if !likely50(head[4+n:], int64(size)) {
			return nil, nil
		}
	}
	if s.budget -= int64(size); s.budget < 0 {
		return nil, fault(ErrRepair, "too much data looks like a header")
	}
	b, err := s.p.block(pos)
	if err == nil && (b.kind == head50File || b.kind == head50Service) {
		_, err = parseFile(b)
	}
	if err == nil {
		return b, nil
	}
	if !ownError(err) {
		return nil, err
	}
	return nil, nil
}

// likelySize is how much of a header likely50 looks at. It is a multiple of the
// block size of AES.
const likelySize = 96

// likely50 tells whether bytes can be a header of size bytes, from its type on.
// Only the first bytes are there. The checksum of a header tells more, but a
// number in random data can stand for a header of 2 MiB, and to take the checksum
// of so much at each such offset is slow.
func likely50(b []byte, size int64) bool {
	f := fields{b: b[:min(int64(len(b)), size)]}
	// A number that is not there reads as 0, which is good.
	kind, flags := f.vint(), f.vint()
	if kind < head50Main || kind > head50End || flags > 0x7f {
		return false
	}
	extra, tail := uint64(0), uint64(0) // tail is the size of the name.
	if flags&hfl50Extra != 0 {
		extra = f.vint()
	}
	if flags&hfl50Data != 0 {
		f.vint()
	}
	switch kind {
	case head50Main:
		main := f.vint()
		if main&main50VolumeNumber != 0 {
			f.vint()
		}
	case head50Crypt:
		return size <= likelySize
	case head50End:
		f.vint()
	default:
		file := f.vint()
		if file > 0xf {
			return false
		}
		f.vint() // The size.
		f.vint() // The attributes.
		if file&file50Mtime != 0 {
			f.u32()
		}
		if file&file50CRC32 != 0 {
			f.u32()
		}
		f.vint() // The compression.
		if f.vint() > 1 {
			return false // Only Windows and Unix have a number.
		}
		tail = f.vint()
	}
	if f.err != nil {
		return errors.Is(f.err, errShort) && int64(len(b)) < size
	}
	// The name and the extra area are the rest of the header. A later version can
	// have a few bytes more.
	rest := uint64(size - int64(f.pos))
	return extra <= rest && tail <= rest-extra && rest-extra-tail <= 64
}

// after gives the offset to go on from after a block. Its data can be shorter
// than the header says, because bytes went missing. Then the next header is
// not in its place, and can be inside the data. But a header after a signature is
// one of an archive that the block holds.
func (s *scanner50) after(b *block50) (int64, error) {
	next := b.next() - s.p.sfx
	if b.size == 0 || next == s.p.size {
		return next, nil
	}
	if next < s.p.size {
		if n, err := s.check(next); n != nil || err != nil {
			return next, err
		}
	}
	n, err := s.next(b.off - s.p.sfx)
	if n == nil || err != nil || n.start >= b.next() {
		return next, err
	}
	nested, err := hasSignature(s.p.r, b.off, n.start)
	if nested || err != nil {
		return next, err
	}
	return n.start - s.p.sfx, nil
}

// hasSignature looks for the signature of an archive from one offset to another.
func hasSignature(r io.ReaderAt, from, to int64) (bool, error) {
	from = max(from, to-sfxScan)
	format, _, err := findArchive(io.NewSectionReader(r, from, to-from), to-from)
	if err != nil && !ownError(err) {
		return false, err
	}
	return err == nil && format != RAR13, nil
}

// rebuild50 makes an archive from the good headers of another, which starts at an
// offset. It keeps every file with its data, and every service that goes with
// one. A quick-open record and a recovery record do not fit the new archive.
func (p *repairer) rebuild50(in *image, start int64) (*image, error) {
	x := p.parser50(in, in.size, start)
	c := &scanner50{p: x, budget: maxScan(in.size)}
	var main *block50
	var v volume50
	lead, blocks := new(image), new(image)
	lead.addInput(in, 0, start)
	lead.addBytes([]byte(sig50))
	var crypt *crypter50
	next := false
	for pos := int64(0); ; {
		b, err := c.next(pos)
		if err != nil {
			return nil, err
		}
		if b == nil {
			break
		}
		if pos, err = c.after(b); err != nil {
			return nil, err
		}
		if b.next() > in.size {
			continue // The data is cut off.
		}
		switch b.kind {
		case head50Crypt:
			if crypt != nil {
				continue
			}
			if x.keys, err = x.headerKeys(b); err != nil {
				return nil, err
			}
			crypt = &crypter50{keys: x.keys.Keys50, headers: true, random: func(iv []byte) { _, _ = rand.Read(iv) }} // It never fails.
			lead.addInput(in, b.start, b.next()-b.start)
		case head50Main:
			if main == nil {
				main = b
			}
		case head50End:
			next = false
			if flags, _, err := readVint(b.body); err == nil {
				next = flags&end50NextVolume != 0
			}
		default:
			f, err := parseFile(b)
			if err != nil {
				return nil, err
			}
			next = false
			if b.kind == head50File {
				v.files = append(v.files, f)
			} else if f.name == "RR" || f.name == "QO" {
				p.report.RecordLost = p.report.RecordLost || f.name == "RR"
				continue
			}
			blocks.addInput(in, b.start, b.next()-b.start)
		}
	}
	if len(v.files) == 0 {
		return nil, fault(ErrRepair, "no file has a good header")
	}
	first, err := crypt.seal(mainHeader50(main, v.files))
	if err != nil {
		return nil, err
	}
	last := header50{kind: head50End, flags: hfl50SkipUnknown, specific: []byte{0}}
	if next || v.goesOn() {
		last.specific[0] = end50NextVolume
	}
	end, err := crypt.seal(&last)
	if err != nil {
		return nil, err
	}
	out := lead
	out.addBytes(first)
	for _, part := range blocks.parts {
		out.addInput(in, part.off, part.size)
	}
	out.addBytes(end)
	if _, err := p.open(out); err != nil {
		if repairFault(err) {
			err = &faultError{kind: ErrRepair, err: err}
		}
		return nil, err
	}
	return out, nil
}

// mainHeader50 makes the main header of an archive with some files. It keeps
// what the old one says, if that is good, except where the records are.
func mainHeader50(old *block50, files []*file50) *header50 {
	h := &header50{kind: head50Main}
	if old == nil {
		flags := uint64(0)
		for _, f := range files {
			if f.solid() {
				flags |= main50Solid
			}
			if f.splitBefore() || f.splitAfter() {
				flags |= main50Volume
			}
		}
		h.specific = appendVint(nil, flags)
		return h
	}
	h.flags = old.flags &^ (hfl50Extra | hfl50Data)
	flags, n, err := readVint(old.body)
	if err == nil {
		h.specific = append(appendVint(nil, flags&^main50Recovery), old.body[n:]...)
	}
	_ = records(old.extra, false, func(kind uint64, data []byte) error {
		if kind != 1 {
			h.extra = appendRecord(h.extra, kind, data)
		}
		return nil
	})
	if len(h.extra) > 0 {
		h.flags |= hfl50Extra
	}
	return h
}
