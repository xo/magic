package rar

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xo/magic/compress/rar/internal/blake2sp"
	"github.com/xo/magic/compress/rar/internal/pack50"
)

// record50 is a record of an extra area.
type record50 struct {
	kind uint64
	data []byte
}

// splitRecords gives the records of an extra area, and the bytes after the last
// good one. It accepts what the function records accepts.
func splitRecords(extra []byte, service bool) (list []record50, rest []byte) {
	for len(extra) > 0 {
		size, n, err := readVint(extra)
		if err != nil || size == 0 || size > uint64(len(extra)-n) {
			return list, extra
		}
		record, left := extra[n:n+int(size)], extra[n+int(size):]
		kind, k, err := readVint(record)
		if err != nil {
			return list, extra
		}
		if service && kind == extra50Subdata && len(left) == 1 {
			record, left = extra[n:], nil
		}
		list = append(list, record50{kind, record[k:]})
		extra = left
	}
	return list, nil
}

// kept50 is the header of a file or a service from another archive. It holds
// everything that the header had, also what this package does not know.
type kept50 struct {
	kind, flags uint64
	fileFlags   uint64
	unpacked    uint64
	attr        uint64
	mtime       []byte // 4 bytes, or none.
	crc         uint32
	info, host  uint64
	name        string // As the archive holds it.
	tail        []byte // The bytes after the fields.
	extra       []record50
	rest        []byte // The bytes after the records.
	sum         []byte // The BLAKE2sp hash, or nil.
	crypt       *crypt50
}

// newKept50 joins the headers of the first and the last part of a file.
func newKept50(first, last *file50) *kept50 {
	const own = hfl50Extra | hfl50Data | hfl50SplitBefore | hfl50SplitAfter
	f := fields{b: first.body}
	k := &kept50{
		kind: first.kind, flags: first.flags &^ own,
		fileFlags: f.vint() &^ (file50CRC32 | file50UnknownSize), unpacked: first.unpacked, attr: first.attr,
		crc: last.crc, info: first.info, host: first.host,
	}
	k.flags |= (first.flags | last.flags) & hfl50Data
	k.fileFlags |= last.fileFlags & file50CRC32
	switch {
	case first.sizeKnown():
	case last.sizeKnown():
		k.unpacked = last.unpacked
	default:
		// The last header holds the size all the same.
		k.fileFlags |= file50UnknownSize
		k.unpacked = last.unpacked
	}
	f.vint()
	f.vint()
	if first.hasMtime {
		k.mtime = f.bytes(4)
	}
	if first.hasCRC() {
		f.u32()
	}
	f.vint()
	f.vint()
	k.name = string(f.bytes(f.vint()))
	k.tail = f.b[f.pos:]
	k.extra, k.rest = splitRecords(first.extra, first.kind == head50Service)
	if last.hasHash && last.hashType == 0 && len(last.hash) == blake2sp.Size {
		k.sum = last.hash
	}
	if first != last {
		// Only the last part has the checksum of the file.
		k.replace(extra50Hash, nil)
		if k.sum != nil {
			k.replace(extra50Hash, append([]byte{0}, k.sum...))
		}
	}
	if first.crypt != nil {
		c := *first.crypt
		if last.crypt != nil {
			c.flags = last.crypt.flags
		}
		k.crypt = &c
	}
	return k
}

// replace changes the data of the record of a kind, or adds the record. No data
// removes it.
func (k *kept50) replace(kind uint64, data []byte) {
	is := func(r record50) bool { return r.kind == kind }
	i := slices.IndexFunc(k.extra, is)
	if i >= 0 {
		k.extra = slices.DeleteFunc(slices.Clone(k.extra), is)
	} else {
		i = len(k.extra)
	}
	if data != nil {
		k.extra = slices.Insert(slices.Clone(k.extra), i, record50{kind, data})
	}
}

// record gives the encryption record with some flags.
func (c *crypt50) record(flags uint64) []byte {
	b := appendVint(nil, c.version)
	b = append(appendVint(b, flags), c.count)
	b = append(append(b, c.salt[:]...), c.iv[:]...)
	if c.check != nil {
		b = append(b, c.check[:]...)
	}
	return b
}

// header makes the header of m, or of a part of it if sums is not nil. It keeps
// all that does not depend on the packed data. If the file was packed again, the
// rest comes from m.
func (k *kept50) header(m *member50, size int64, sums *fragmentSums) *header50 {
	crc, sum := m.crc, m.sum
	if sums != nil {
		crc, sum = sums.crc, sums.sum
	}
	h := &header50{kind: k.kind, flags: k.flags, size: size}
	flags, again := k.fileFlags, m.copied.again
	if size > 0 || again {
		h.flags |= hfl50Data
	}
	if again {
		flags = flags&^file50UnknownSize | file50CRC32
		if m.crypt != nil {
			own := uint64(cryptCheck | cryptMAC)
			if sums != nil {
				own = cryptCheck
			}
			h.extra = m.crypt.record(h.extra, own)
		}
		if sum != nil {
			h.extra = appendRecord(h.extra, extra50Hash, append([]byte{0}, sum...))
		}
	}
	for _, r := range k.extra {
		data := r.data
		switch {
		case again && (r.kind == extra50Crypt || r.kind == extra50Hash):
			continue
		case r.kind == extra50Crypt && sums != nil && k.crypt.flags&cryptMAC != 0:
			// The checksums of a part are plain.
			data = k.crypt.record(k.crypt.flags &^ cryptMAC)
		case r.kind == extra50Crypt:
			data = k.crypt.record(k.crypt.flags)
		case r.kind == extra50Hash && k.sum != nil:
			data = append([]byte{0}, sum...)
		}
		h.extra = appendRecord(h.extra, r.kind, data)
	}
	h.extra = append(h.extra, k.rest...)
	if len(h.extra) != 0 {
		h.flags |= hfl50Extra
	}
	f := fileFields{
		name: k.name, unpacked: m.unpacked, crc: crc, attr: k.attr, mtime: k.mtime, info: m.info, host: k.host,
		flags: flags, kept: true,
	}
	h.specific = append(f.image(), k.tail...)
	return h
}

// keep50 keeps the header of a file of RAR 5, with the changes of the entry.
func (w *Writer) keep50(e *entry, c *coder50) error {
	k := newKept50(c.first, c.last)
	f := e.copied.f
	e.copied.k50 = k
	if e.renamed() {
		name := e.Name
		if f.Version != 0 {
			// The number of an old copy is in a record of its own.
			version := uint64(0)
			if i := strings.LastIndexByte(name, ';'); i >= 0 {
				if n, err := strconv.ParseUint(name[i+1:], 10, 64); err == nil {
					name, version = name[:i], n
				}
			}
			k.replace(extra50Version, appendVint([]byte{0}, version))
		}
		k.name = encodeName50(name)
	}
	if e.retimed() {
		for _, t := range [...]time.Time{e.Modified, e.Created, e.Accessed} {
			if !t.IsZero() && !filetimeFits(t) {
				return fault(ErrOption, "a time of a file is out of range")
			}
		}
		mtime, record := fileTimes50(&e.FileHeader)
		k.mtime = mtime
		k.fileFlags &^= file50Mtime
		if mtime != nil {
			k.fileFlags |= file50Mtime
		}
		k.replace(extra50Time, record)
	}
	if e.remoded() {
		k.host, k.attr = e.attributes50()
	}
	if e.copied.owned {
		k.replace(extra50Owner, ownerData50(e.copied.owner))
	}
	if e.Linkname != f.Linkname {
		if f.Link == LinkNone || e.Linkname == "" || strings.ContainsRune(e.Linkname, 0) {
			return fault(ErrOption, "the target of a link is empty or has a zero byte, or the file is no link")
		}
		target := encodeName50(e.Linkname)
		if k.unpacked == uint64(len(c.first.target)) {
			k.unpacked = uint64(len(target))
		}
		b := appendVint(appendVint(nil, c.first.redir), c.first.redirFlag)
		k.replace(extra50Redir, append(appendVint(b, uint64(len(target))), target...))
	}
	e.name = k.name
	for _, t := range f.trail {
		if e.Comment != "" && t.first50.name == "CMT" {
			continue // The new comment takes its place.
		}
		s := newKept50(t.first50, t.last50)
		m := s.member(&entry{copied: &copied{k50: s}})
		e.copied.trail50 = append(e.copied.trail50, cut{member: m, data: parted(t.parts), size: parted(t.parts).size()})
	}
	return nil
}

// member gives the fields of a file that keeps its packed data.
func (k *kept50) member(e *entry) *member50 {
	return &member50{entry: e, unpacked: int64(k.unpacked), crc: k.crc, sum: k.sum, info: k.info}
}

// emitCopy hands a copy to a.emit with the packed data that it had.
func (a *archive50) emitCopy(i int) error {
	e := a.entries[i]
	return a.emit(e.copied.k50.member(e), payload50{data: e.copied.f.packedData(), size: e.copied.size})
}

// goOn gives a packer for a group that comes after a copy in a solid archive.
// Its members go on from the data of that copy, as rar does it. They start anew
// if the Reader cannot decode the copy, or if its dictionary is not the one that
// they need.
func (a *archive50) goOn(p *pack50.Packer, members []int, f *File) (*pack50.Packer, error) {
	c, ok := f.coder.(*coder50)
	if !ok {
		return p, nil
	}
	dict, v7, err := c.first.dictionary()
	if err != nil || v7 != p.V7() || a.opts.Dictionary > dict || p.Dict() > dict && dict < goOnDict {
		return p, nil //nolint:nilerr // the members do not need this dictionary
	}
	// A reader makes its dictionary for the first member. The members after it
	// cannot have a larger one.
	o := a.plan
	o.Dict = min(p.Dict(), dict)
	next, err := a.newPacker50(o, members)
	if err != nil {
		return p, nil //nolint:nilerr // the size of the dictionary is not one for this Writer
	}
	history, err := f.history(int(next.Dict()))
	switch {
	case err != nil && !ownError(err):
		return nil, err
	case err == nil:
		next.GoOn(history)
		return next, nil
	}
	return p, nil
}

// goOnDict is the size of a dictionary that is large enough to go on with, even
// if the members would get a larger one.
const goOnDict = 1 << 20

// history decodes a file of a solid archive, and gives the last n bytes that the
// file after it can reach.
func (f *File) history(n int) ([]byte, error) {
	s, err := f.r.session(f)
	if err != nil {
		return nil, err
	}
	defer f.r.release(s)
	st, err := s.start(f)
	if err != nil {
		return nil, err
	}
	s.cur = nil
	if _, err := io.Copy(io.Discard, st); err != nil {
		return nil, err //nolint:wrapcheck // the error of the reader, as it is
	}
	if s.d50 == nil {
		return nil, nil
	}
	return s.d50.History(n), nil
}

// trail gives the services that come after a copy.
func (m *member50) trail() []cut {
	if m.copied == nil {
		return nil
	}
	return m.copied.trail50
}

// widerCopy bounds what a copy adds to an archive, except its name and what a
// new file adds too.
func (e *entry) widerCopy() uint64 {
	if e.copied == nil {
		return 0
	}
	n := uint64(0)
	if e.raw() {
		n += 2 * uint64(e.copied.size)
	}
	// The bytes of a header are few, unless it holds more than usual.
	wide := func(m *member50) uint64 {
		return uint64(max(len(m.header(0, nil).image())-2*len(m.copied.k50.name)-512, 0))
	}
	n += wide(e.copied.k50.member(e))
	for _, c := range e.copied.trail50 {
		n += 2*uint64(c.size) + 2*uint64(len(c.member.copied.k50.name)) + 1024 + wide(c.member)
	}
	return n
}

// trail50 gives the last file the services that come before file j of a volume.
func (r *Reader) trail50(set *volumeSet, v *volume50, j int) {
	if set.last == nil {
		return
	}
	for i, s := range v.services {
		if v.fileOf[i] != j || s.name == "QO" || s.name == "RR" || s.name == producerName {
			continue
		}
		p := part{r: v.r, off: s.off, size: s.size}
		if s.splitBefore() {
			trail := set.last.trail
			// The rest of a service that has no start is of no use.
			if n := len(trail); n > 0 && trail[n-1].last50.splitAfter() && trail[n-1].last50.name == s.name {
				t := trail[n-1]
				t.last50 = s
				t.parts = append(t.parts, p)
				if s.name == "CMT" {
					set.last.comment = r.comment50(t.parts, t.first50)
				}
			}
			continue
		}
		set.last.trail = append(set.last.trail, &trailer{first50: s, last50: s, parts: []part{p}})
		if s.name == "CMT" && set.last.comment == nil {
			set.last.comment = r.comment50([]part{p}, s)
		}
	}
}

// setOrigin50 reads what WriterOptions needs of the first volume.
func (r *Reader) setOrigin50(v *volume50) {
	r.origin = origin{name: v.name, created: v.created}
	for _, s := range v.services {
		switch s.name {
		case "QO":
			r.origin.quickOpen = true
		case "RR":
			f := fields{b: s.subdata}
			if n := f.vint(); f.err == nil && n <= maxRecovery {
				r.origin.recovery = int(n)
			}
		}
	}
}
