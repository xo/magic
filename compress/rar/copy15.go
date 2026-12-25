package rar

import (
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/xo/magic/compress/rar/internal/pack"
	"github.com/xo/magic/compress/rar/internal/recovery"
	"github.com/xo/magic/compress/rar/internal/unpack"
)

// after15 is a block that belongs to the file before it, in one volume. One of
// service and sub is not nil.
type after15 struct {
	files   int // The number of files before it in the volume.
	service *file15
	sub     *block15
	off     int64 // Where the data starts in the file.
}

// keepAfter keeps a service for a copy of the file before it. The recovery
// record and the marks of the whole archive are not services of a file.
func (v *volume15) keepAfter(f *file15) {
	switch f.name {
	case "RR":
		v.protected = f.start
		tags := (f.start + recovery.Sector - 1) / recovery.Sector * 2
		if n := int64(f.unpacked) - tags; f.unpacked <= math.MaxInt64 && n > 0 && n%recovery.Sector == 0 {
			v.parity = n / recovery.Sector
		}
	case producerName, "AV":
	default:
		v.after = append(v.after, after15{files: len(v.files), service: f, off: f.off})
	}
}

// trail15 gives the last file the blocks that come before file j of a volume.
func (r *Reader) trail15(set *volumeSet, src io.ReaderAt, v *volume15, j int) {
	if set.last == nil {
		return
	}
	for _, b := range v.after {
		if b.files != j {
			continue
		}
		if b.sub != nil {
			set.last.trail = append(set.last.trail, &trailer{sub: b.sub, parts: []part{{r: src, off: b.off, size: b.sub.add}}})
			continue
		}
		s := b.service
		p := part{r: src, off: b.off, size: int64(s.packed)}
		if s.splitBefore() {
			// The rest of a service that has no start is of no use.
			trail := set.last.trail
			if n := len(trail); n > 0 && trail[n-1].last15 != nil && trail[n-1].last15.splitAfter() && trail[n-1].last15.name == s.name {
				trail[n-1].last15 = s
				trail[n-1].parts = append(trail[n-1].parts, p)
			}
			continue
		}
		set.last.trail = append(set.last.trail, &trailer{first15: s, last15: s, parts: []part{p}})
	}
}

// setOrigin15 reads what WriterOptions needs of the first volume. A record of
// these formats has its number of sectors, and not its percentage.
func (r *Reader) setOrigin15(v *volume15) {
	if r.Format >= RAR20 && v.protected > 0 && v.parity > 0 {
		r.origin.recovery = recovery.PercentOf(v.protected, v.parity)
	}
}

// isOwner tells whether the block holds the owner of a file.
func (t *trailer) isOwner() bool {
	if t.sub != nil {
		return ownerNames(padded(t.sub.head)) > 0
	}
	return t.first15 != nil && t.first15.name == serviceOwner
}

// service15 is a block to write after a file.
type service15 struct {
	record *record15 // nil for a block of RAR 2.x.
	head   []byte    // The header of such a block.
	data   parted
}

// newKept15 joins the headers of the first and the last part of a file or a
// service. It keeps everything that the header had, also what this package does
// not know.
func newKept15(first, last, known *file15) *record15 {
	h := first.head
	at := file15Size
	if first.flags&file15Large != 0 {
		at += 8
	}
	name := int(binary.LittleEndian.Uint16(h[26:]))
	r := &record15{
		kind: first.kind, name: string(h[at : at+name]), format: RAR29, unpacked: int64(known.unpacked),
		crc: last.crc, mtime: first.mtime, host: first.host, attr: first.attr, method: first.method,
		flags: first.flags &^ (long15 | file15SplitBefore | file15SplitAfter | file15Large | file15Salt),
		salt:  first.salt, large: first.flags&file15Large != 0, kept: true, version: first.version,
	}
	at += name
	if first.salt != nil {
		at += len(first.salt)
	}
	r.extra = h[at:len(h):len(h)]
	return r
}

// keep15 keeps the header of a file of RAR 1.5 to 4.x, with the changes of the
// entry.
func (w *Writer) keep15(e *entry, c *coder15) error {
	f := e.copied.f
	known := c.known
	if known == nil {
		known = c.last
	}
	r := newKept15(c.first, c.last, known)
	r.packed = e.copied.size
	e.copied.k15 = r
	modern := w.opts.Format >= RAR29 || r.version >= 29
	comment, rest := c.first.comment, r.extra
	rest = rest[len(comment):]
	if comment != nil && c.first.fits() {
		r.fit, rest = true, nil
	}
	if e.renamed() {
		name, wide, err := copyName15(e.Name)
		if err != nil {
			return err
		}
		r.name = name
		r.flags &^= file15Unicode
		if wide {
			r.flags |= file15Unicode
		}
		if e.Version != 0 {
			r.flags |= file15Version
		}
	}
	// The record of the times cannot stay next to a new comment.
	if e.retimed() || e.Comment != "" && r.flags&file15ExtTime != 0 {
		mtime, ext, err := copyTimes15(&e.FileHeader, modern && comment == nil && e.Comment == "")
		if err != nil {
			return err
		}
		r.mtime, rest = mtime, ext
		r.flags &^= file15ExtTime
		if ext != nil {
			r.flags |= file15ExtTime
		}
	}
	if e.remoded() {
		format := w.opts.Format
		if r.version >= 20 {
			format = max(format, RAR20)
		}
		r.host, r.attr = e.attributes15(format)
	}
	switch {
	case e.Linkname != f.Linkname:
		return fault(ErrOption, "the target of a link is the data of the file, and a copy cannot change it")
	case len(e.Comment) > maxComment15:
		return fault(ErrOption, "the comment of a file is too long")
	case w.opts.EncryptHeaders && (e.Comment != "" || comment != nil):
		return fault(ErrOption, "encrypted headers have no comments of files")
	}
	if e.Comment != "" {
		comment = commentBlock15(e.Comment)
		r.flags |= file15Comment
		r.fit = true
	}
	r.extra = slices.Concat(comment, rest)
	e.name = r.name
	if _, err := r.image(); err != nil {
		return err
	}
	if o := e.copied.owner; o != nil {
		m := ownerRecord15(w.opts.Format, o)
		m.mtime = r.mtime
		e.copied.trail15 = append(e.copied.trail15, service15{record: m})
	}
	for _, t := range f.trail {
		if e.copied.owned && t.isOwner() {
			continue
		}
		s := service15{data: t.parts}
		if t.sub != nil {
			if w.volumes != nil && w.opts.Format < RAR29 {
				return fault(ErrOption, "volumes of this format cannot hold the blocks after a file")
			}
			s.head = t.sub.head
		} else {
			s.record = newKept15(t.first15, t.last15, t.last15)
			s.record.packed = s.data.size()
		}
		e.copied.trail15 = append(e.copied.trail15, s)
	}
	return nil
}

// fits tells whether a header with a comment ends in the bytes of fitSum15.
func (f *file15) fits() bool {
	n := len(f.head)
	if f.flags&file15ExtTime != 0 || n < file15Size+fit15Size {
		return false
	}
	end := file15Size + int(binary.LittleEndian.Uint16(f.head[26:]))
	if f.flags&file15Large != 0 {
		end += 8
	}
	if f.flags&file15Salt != 0 {
		end += 8
	}
	return end+len(f.comment)+fit15Size == n &&
		uint16(crc32.ChecksumIEEE(f.head[2:])) == binary.LittleEndian.Uint16(f.head)
}

// copyName15 gives a new name of a copy as rar writes it, with backslashes.
func copyName15(name string) (raw string, wide bool, err error) {
	name = strings.ReplaceAll(name, "/", `\`)
	if len(name) >= 2 && name[1] == ':' && isLetter(name[0]) || name[0] == '\\' {
		return "", false, fault(ErrOption, "the name of a file is not relative")
	}
	raw, wide = encodeName15(name)
	if len(raw) > math.MaxUint16-file15Size {
		return "", false, fault(ErrOption, "the name of a file is too long")
	}
	return raw, wide, nil
}

// copyTimes15 gives new times of a copy. Only RAR 2.9 and later have the record
// of the fractions and the other times, and rar does not read it next to a
// comment.
func copyTimes15(h *FileHeader, record bool) (mtime uint32, ext []byte, err error) {
	if !record && (!h.Created.IsZero() || !h.Accessed.IsZero()) {
		return 0, nil, fault(ErrOption, "the format, or a file with a comment in it, has only the time of the last change")
	}
	mtime, ext, ok := extTimes15(h.Modified, h.Created, h.Accessed)
	if !ok {
		return 0, nil, fault(ErrOption, "a time of a file is not from 1980 to 2107")
	}
	if !record {
		ext = nil
	}
	return mtime, ext, nil
}

// goOn gives a packer for a group that comes after a copy in a solid archive, as
// archive50.goOn does. The members of RAR 1.3 and 1.5 never come after a copy.
func (p *packer15) goOn(k *pack.Packer, members []int, f *File) (*pack.Packer, error) {
	c, ok := f.coder.(*coder15)
	if !ok {
		return k, nil
	}
	dict := c.first.dictionary()
	if p.opts.Dictionary > dict || k.Dict() > dict && dict < goOnDict {
		return k, nil // The members need a larger dictionary.
	}
	// A reader makes its dictionary for the first member, so the others have the
	// same one.
	o := p.plan
	o.Dict = dict
	if p.opts.Dictionary != 0 {
		o.Dict = p.opts.Dictionary
	}
	next, err := p.newPacker15(o, members)
	if err != nil {
		return nil, err
	}
	var state unpack.State
	err = f.decoded(func(d *decoders) {
		switch d := d.old.(type) {
		case *unpack.Decoder20:
			if ok = p.opts.Format == RAR20; ok {
				state, ok = d.State(int(o.Dict))
			}
		case *unpack.Decoder29:
			if ok = p.opts.Format == RAR29; ok {
				state, ok = d.State(int(o.Dict))
			}
		default:
			ok = false
		}
	})
	switch {
	case err != nil && !ownError(err):
		return nil, err
	case err == nil && ok && next.GoOn(pack.State(state)):
		return next, nil
	}
	return k, nil
}

// repacked gives the header of a copy that was packed again. The caller sets
// the packed size.
func (a *archive15) repacked(e *entry, r pack.Result) *record15 {
	const own = file15Password | file15Solid | file15Directory
	m := *e.copied.k15
	m.format, m.kept, m.large = a.opts.Format, false, false
	m.unpacked, m.crc, m.method = e.size, e.crc32, r.Method
	m.flags = m.flags&^own | a.packer.dictFlags
	m.salt = nil
	if r.Solid {
		m.flags |= file15Solid
	}
	if a.sealed(e) {
		m.flags |= file15Password
		m.salt = a.crypt.salt
	}
	return &m
}

// emitCopy hands a copy to a.emit with the packed data that it had.
func (a *archive15) emitCopy(i int) error {
	c := a.entries[i].copied
	m := *c.k15
	return a.send(i, &m, c.f.packedData())
}

// send hands a member to a.emit, and then the blocks and the services that
// belong to it.
func (a *archive15) send(i int, m *record15, data io.ReaderAt) error {
	if err := a.emit(i, m, data); err != nil {
		return err
	}
	e := a.entries[i]
	for _, s := range e.trail15() {
		if s.record != nil {
			m := *s.record
			if err := a.emit(-1, &m, s.data); err != nil {
				return err
			}
			continue
		}
		head, err := a.crypt.seal(s.head[:len(s.head):len(s.head)])
		if err != nil {
			return err
		}
		if err := a.block(head, s.data, s.data.size()); err != nil {
			return err
		}
	}
	return a.packServices(e, func(m *record15, data io.ReaderAt) error { return a.emit(i, m, data) })
}

// trail15 gives the blocks that come after a copy.
func (e *entry) trail15() []service15 {
	if e.copied == nil {
		return nil
	}
	return e.copied.trail15
}

// writeBlock writes a block that cannot go on in another volume.
func (v *volumes15) writeBlock(head []byte, data io.ReaderAt, size int64) error {
	if err := v.makeRoom(int64(len(head))+size, false); err != nil {
		return err
	}
	if err := v.put(head); err != nil {
		return err
	}
	v.parts++
	_, err := io.Copy(putter{v}, io.NewSectionReader(data, 0, size))
	return err //nolint:wrapcheck // the error of the reader, as it is
}

// keep13 keeps the header of a file of RAR 1.3, with the changes of the entry.
func (w *Writer) keep13(e *entry, c *coder13) error {
	f, k := e.copied.f, *c.first
	switch {
	case w.volumes != nil && (e.Dir || len(w.entries) > 0):
		return fault(ErrOption, "volumes of this format hold one file, and no directories")
	case e.Linkname != f.Linkname:
		return fault(ErrOption, "the format does not have this kind of link")
	case len(e.Comment) > maxComment15:
		return fault(ErrOption, "the comment of a file is too long")
	}
	e.name, e.mtime, e.sum13 = k.name, k.mtime, sum13(c.last.sum)
	if e.renamed() {
		e.name = strings.ReplaceAll(e.Name, "/", `\`)
		if len(e.name) > math.MaxUint8 {
			return fault(ErrOption, "the name of a file is too long")
		}
	}
	if e.retimed() {
		var err error
		if e.mtime, _, err = copyTimes15(&e.FileHeader, false); err != nil {
			return err
		}
	}
	if e.remoded() {
		_, attr := e.attributes15(RAR13)
		k.attr = byte(attr)
	}
	e.copied.k13 = &k
	return nil
}
