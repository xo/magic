package rar

import (
	"encoding/binary"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/xo/magic/compress/rar/internal/blake2sp"
)

// The names of the services that belong to the file before them.
const (
	serviceOwner  = "UOW" // The owner of a file of Unix, in RAR 2.9 to 4.x.
	serviceACL    = "ACL"
	serviceStream = "STM"
)

const (
	// extra50Owner is the record of the owner of a file of Unix.
	extra50Owner  = 6
	host15Windows = 2
	// child15 is the flag of a service that belongs to the file before it. rar
	// then deletes it with the file.
	child15 = file15Solid
	// hfl50Child is the flag of a block that belongs to the file before it.
	hfl50Child = 1 << 5

	// maxACL is the largest access control list, in bytes. Windows holds the
	// size of each of the two lists of a file in 16 bits.
	maxACL = 256 << 10
)

// The flags of the owner record of RAR 5.
const (
	ownerUser = 1 << iota
	ownerGroup
	ownerUID
	ownerGID
)

// Owner is the owner of a file of Unix, as rar -ow keeps it. rar writes a
// number only if the system has no name for it. When it extracts a file, it
// takes the name first.
type Owner struct {
	// User and Group are the names, or empty.
	User, Group string
	// UID and GID are the numbers. They count only if HasUID and HasGID are
	// set. Only RAR 5 and RAR 7 hold them.
	UID, GID       uint64
	HasUID, HasGID bool
}

// Stream is an alternate data stream of a file of NTFS, as rar -os keeps it.
type Stream struct {
	// Name is the name as the archive holds it. rar puts a colon before it, as
	// in ":Zone.Identifier". It can hold a path. Make sure that it is safe
	// before you create a stream with it.
	Name string
	// Size is the size of the data, or -1 when the archive does not hold it.
	Size int64

	file *File
}

// Open opens the stream for reading, as File.Open does. A stream is packed on
// its own, also in a solid archive.
func (s *Stream) Open() (io.ReadCloser, error) {
	return s.file.openAlone()
}

// ReadACL gives the access control list of a file of NTFS, or nil. It is a
// security descriptor of Windows in its self-relative form, as rar -ow keeps
// it. The package does not look into it.
func (f *File) ReadACL() ([]byte, error) {
	if f.acl == nil {
		return nil, nil
	}
	r, err := f.acl.openAlone()
	if err != nil {
		return nil, err
	}
	defer r.Close() //nolint:errcheck // the first Close of a file does not fail
	b, err := io.ReadAll(io.LimitReader(r, maxACL+1))
	if err != nil {
		return nil, err //nolint:wrapcheck // the error of the package, as it is
	}
	if len(b) > maxACL {
		return nil, fault(ErrFormat, "the access control list is too long")
	}
	return b, nil
}

// openAlone opens a file that does not need the files before it, with a decoder
// of its own.
func (f *File) openAlone() (io.ReadCloser, error) {
	if f.err != nil {
		return nil, f.err
	}
	st, err := f.coder.open(f, new(session))
	if err != nil {
		return nil, err
	}
	return &fileReader{st: st}, nil
}

// addService adds the part of a service in one volume. The service belongs to
// the last file before it. stream is the name of a stream.
func (s *volumeSet) addService(f *File, kind, stream string, before, after bool, join func(first *File) error) {
	if s.services == nil {
		s.services = new(volumeSet)
	}
	n := len(s.services.files)
	s.services.add(f, before, after, join)
	if len(s.services.files) == n || len(s.files) == 0 {
		return // It is a later part, or no file is before it.
	}
	host := s.files[len(s.files)-1]
	switch {
	case kind == serviceACL && host.acl == nil:
		host.acl = f
	case kind == serviceStream && stream != "":
		host.Streams = append(host.Streams, &Stream{Name: stream, Size: f.UnpackedSize, file: f})
	}
}

// addServices50 adds the services of a volume that come after its first files.
// It gives the number of the services that are done.
func (r *Reader) addServices50(set *volumeSet, src io.ReaderAt, v *volume50, done, files int) int {
	for ; done < len(v.services) && v.fileOf[done] <= files; done++ {
		h := v.services[done]
		if h.name != serviceACL && h.name != serviceStream {
			continue
		}
		plain := *h
		plain.fileFlags &^= file50Directory
		stream, _, _ := strings.Cut(string(h.subdata), "\x00")
		set.addService(r.file50(src, &plain), h.name, stream, h.splitBefore(), h.splitAfter(), func(first *File) error {
			c, ok := first.coder.(*coder50)
			if !ok {
				return fault(ErrVolume, "the volumes have different formats")
			}
			return c.join(first, &plain)
		})
	}
	return done
}

// addServices15 does the same for RAR 2.0 to 4.x.
func (r *Reader) addServices15(set *volumeSet, src io.ReaderAt, v *volume15, done, files int) int {
	for ; done < len(v.services) && v.fileOf[done] <= files; done++ {
		h := v.services[done]
		if h.name == serviceOwner {
			if n := len(set.files); n > 0 && set.files[n-1].Owner == nil {
				set.files[n-1].Owner = parseOwner15(h.subdata)
			}
			continue
		}
		f := r.file15(src, h)
		if c, ok := f.coder.(*coder15); ok {
			c.alone = true
		}
		set.addService(f, h.name, streamName15(h.subdata), h.splitBefore(), h.splitAfter(), func(first *File) error {
			c, ok := first.coder.(*coder15)
			if !ok {
				return fault(ErrVolume, "the volumes have different formats")
			}
			return c.join(first, h)
		})
	}
	return done
}

// splitService takes the fields of a service of RAR 2.9 to 4.x from the end of
// its header. The salt comes after them, and not before as in a file header.
func (f *file15) splitService(rest []byte) error {
	if f.flags&file15Salt != 0 {
		n := len(rest) - 8
		if n < 0 {
			return fault(ErrFormat, "a salt goes past its header")
		}
		f.salt = (*[8]byte)(rest[n:])
		rest = rest[:n]
	}
	f.subdata = rest
	return nil
}

// ownerOf15 reads a block of RAR 2.0 with the owner of a file. names follow the
// header h. The result has the form of the service of RAR 2.9.
func ownerOf15(h, names []byte) *file15 {
	user := int(binary.LittleEndian.Uint16(h[14:]))
	return &file15{name: serviceOwner, subdata: []byte(string(names[:user]) + "\x00" + string(names[user:]))}
}

// parseOwner15 reads the names of an owner. Each one ends with a zero byte, or
// with the end of the data.
func parseOwner15(b []byte) *Owner {
	user, rest, _ := strings.Cut(string(b), "\x00")
	group, _, _ := strings.Cut(rest, "\x00")
	if user == "" && group == "" {
		return nil
	}
	return &Owner{User: user, Group: group}
}

// streamName15 reads the name of a stream, which RAR 2.9 to 4.x hold in UTF-16.
func streamName15(b []byte) string {
	units := make([]uint16, 0, len(b)/2)
	for ; len(b) >= 2; b = b[2:] {
		u := binary.LittleEndian.Uint16(b)
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}

// parseOwner50 reads the record of an owner. RAR reads an archive with an owner
// that it cannot read, so the result is then nil.
func parseOwner50(data []byte) *Owner {
	r := fields{b: data}
	flags := r.vint()
	o := new(Owner)
	if flags&ownerUser != 0 {
		o.User = string(r.bytes(r.vint()))
	}
	if flags&ownerGroup != 0 {
		o.Group = string(r.bytes(r.vint()))
	}
	if flags&ownerUID != 0 {
		o.UID, o.HasUID = r.vint(), true
	}
	if flags&ownerGID != 0 {
		o.GID, o.HasGID = r.vint(), true
	}
	if r.err != nil || *o == (Owner{}) {
		return nil
	}
	return o
}

// appendOwner50 adds the record of an owner to an extra area.
func appendOwner50(b []byte, o *Owner) []byte {
	if data := ownerData50(o); data != nil {
		return appendRecord(b, extra50Owner, data)
	}
	return b
}

// ownerData50 gives the data of the record of an owner, or nil for no owner.
func ownerData50(o *Owner) []byte {
	if o == nil || *o == (Owner{}) {
		return nil
	}
	flags := uint64(0)
	var data []byte
	for i, name := range [...]string{o.User, o.Group} {
		if name != "" {
			flags |= ownerUser << i
			data = append(appendVint(data, uint64(len(name))), name...)
		}
	}
	if o.HasUID {
		flags |= ownerUID
		data = appendVint(data, o.UID)
	}
	if o.HasGID {
		flags |= ownerGID
		data = appendVint(data, o.GID)
	}
	return append(appendVint(nil, flags), data...)
}

// prepareOwner checks what the format can hold of the owner of an entry.
func (w *Writer) prepareOwner(e *entry) error {
	o := e.Owner
	if o == nil || *o == (Owner{}) {
		e.Owner = nil
		return nil
	}
	owner := *o
	e.Owner = &owner
	switch {
	case w.opts.Format < RAR20:
		return fault(ErrOption, "the format has no owner of a file")
	case w.opts.Format == RAR20 && w.volumes != nil:
		return fault(ErrOption, "volumes of this format have no owner of a file")
	case w.opts.Format < RAR50 && (o.User == "" && o.HasUID || o.Group == "" && o.HasGID):
		return fault(ErrOption, "the format has no number of an owner")
	case strings.ContainsRune(o.User, 0) || strings.ContainsRune(o.Group, 0):
		return fault(ErrOption, "the name of an owner has a zero byte")
	case len(o.User)+len(o.Group) > math.MaxInt16:
		return fault(ErrOption, "the name of an owner is too long")
	}
	return nil
}

// ownerRecord15 gives the block of an owner of RAR 2.0 to 4.x. It has no data.
func ownerRecord15(f Format, o *Owner) *record15 {
	if f == RAR20 {
		return &record15{kind: head15Sub, format: f, extra: ownerBlock20(o)}
	}
	return &record15{
		kind: head15NewSub, name: serviceOwner, format: f, host: host15Unix, method: 0x30, flags: child15,
		extra: []byte(o.User + "\x00" + o.Group),
	}
}

// ownerBlock20 gives the block of an owner of RAR 2.0. The names follow the
// header, and its checksum covers them too.
func ownerBlock20(o *Owner) []byte {
	const size = 18
	names := o.User + o.Group
	b := head15(size+len(names), head15Sub, long15, size)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(names)))
	b = append(b, 1, 1, 0) // The type of the block, and a level that is not used.
	b = binary.LittleEndian.AppendUint16(b, uint16(len(o.User)))
	b = binary.LittleEndian.AppendUint16(b, uint16(len(o.Group)))
	b = append(b, names...)
	sum15(b, len(b))
	return b
}

// CreateStream adds an alternate data stream of NTFS to the last entry, and
// gives a writer for its data, as Create does. The data of the entry ends here.
// The name gets a colon at its start, if it has none. It needs RAR 2.9 or
// later. A Reader gives the streams in File.Streams.
func (w *Writer) CreateStream(name string) (io.Writer, error) {
	switch {
	case w.closed:
		return nil, errWriterClosed
	case len(w.entries) == 0:
		return nil, fault(ErrOption, "a stream needs a file")
	case w.opts.Format < RAR29:
		return nil, fault(ErrOption, "the format has no streams")
	case strings.Trim(name, ":") == "" || strings.ContainsRune(name, 0) || !utf8.ValidString(name):
		return nil, fault(ErrOption, "the name of a stream is empty or is not text")
	case len(name) > math.MaxInt16/2:
		return nil, fault(ErrOption, "the name of a stream is too long")
	}
	if !strings.HasPrefix(name, ":") {
		name = ":" + name
	}
	subdata := []byte(name)
	if w.opts.Format < RAR50 {
		subdata = nil
		for _, u := range utf16.Encode([]rune(name)) {
			subdata = binary.LittleEndian.AppendUint16(subdata, u)
		}
	}
	if w.last != nil {
		w.last.done = true
	}
	w.last = &entryWriter{w: w, e: w.newService(serviceStream, subdata)}
	host := w.entries[len(w.entries)-1]
	host.services = append(host.services, w.last.e)
	return w.last, nil
}

// newService makes the entry of a service. Its data comes next.
func (w *Writer) newService(kind string, subdata []byte) *entry {
	e := &entry{FileHeader: FileHeader{HostOS: HostWindows}, name: kind, service: true, subdata: subdata, off: w.input.size}
	if w.opts.BLAKE2sp {
		e.hash = blake2sp.New()
	}
	return e
}

// addACL keeps the access control list of an entry.
func (w *Writer) addACL(e *entry) error {
	switch {
	case e.ACL == nil:
		return nil
	case w.opts.Format < RAR29:
		return fault(ErrOption, "the format has no access control lists")
	case len(e.ACL) > maxACL:
		return fault(ErrOption, "the access control list is too long")
	}
	s := w.newService(serviceACL, nil)
	f := entryWriter{w: w, e: s}
	if _, err := f.Write(e.ACL); err != nil {
		return err
	}
	e.services = append(e.services, s)
	e.ACL = nil
	return nil
}

// forServices gives a Writer of the services of e. They are packed on their
// own, with a dictionary that fits them.
func (w *Writer) forServices(e *entry) *Writer {
	s := *w
	s.entries = e.services
	s.opts.Solid, s.opts.SolidByVolume, s.opts.Dictionary = false, false, 0
	s.opts.Coding, s.opts.Filter = CodingAuto, Filter{}
	s.gang = nil // The goroutines are busy with the files.
	for _, service := range s.entries {
		service.mtime = e.mtime
	}
	return &s
}

// prepareVersion puts the number of an old copy where the format holds it. The
// name has it before RAR 5, and a record of its own in RAR 5.
func (w *Writer) prepareVersion(e *entry) {
	if e.Version == 0 {
		return
	}
	suffix := ";" + strconv.FormatUint(e.Version, 10)
	name := strings.TrimSuffix(e.Name, suffix)
	if name == "" {
		name = e.Name
	}
	e.Name = name + suffix
	e.name = e.Name
	if w.opts.Format >= RAR50 {
		e.name = name
	}
}

// encodeName15 gives a name as RAR 1.5 to 4.x hold it, and tells whether it has
// the flag of a name in Unicode. As rar does under Unix, the name comes in
// UTF-8 first, and then in packed UTF-16. A name in ASCII, or one that is not
// UTF-8, stays as it is. rar for Unix cannot read a character over U+FFFF in
// UTF-16, so a name with one has only the UTF-8, which the flag allows too.
func encodeName15(name string) (string, bool) {
	plain := true
	for i := range len(name) {
		plain = plain && name[i] < utf8.RuneSelf
	}
	if plain || !utf8.ValidString(name) {
		return name, false
	}
	if strings.ContainsFunc(name, func(r rune) bool { return r > math.MaxUint16 }) {
		return name, true
	}
	return name + "\x00" + packName(name), true
}

// packName packs a name in UTF-16. It undoes unpackName, for the same name in
// UTF-8 as the old name.
func packName(old string) string {
	units := utf16.Encode([]rune(old))
	// Most characters of a name share their high byte.
	high := uint16(1 << 8) // What rar writes for a name without such a byte.
	for _, u := range units {
		if u > 0xff {
			high = u &^ 0xff
			break
		}
	}
	out := []byte{byte(high >> 8)}
	at, n := 0, 0 // Where the last flags are, and how many modes they hold.
	put := func(mode byte, b ...byte) {
		if n%4 == 0 {
			at = len(out)
			out = append(out, 0)
		}
		out[at] |= mode << (6 - 2*(n%4))
		n++
		out = append(out, b...)
	}
	for i := 0; i < len(units); {
		u := units[i]
		add := byte(0) // The difference from the old name, in a run.
		if u&^0xff == high && i < len(old) {
			add = byte(u) - old[i]
		}
		// In a run, every character differs from the old name by the same number.
		run := 0
		for run < 0x7f+2 && i+run < min(len(units), len(old)) && units[i+run] == u&^0xff|uint16(old[i+run]+add) {
			run++
		}
		switch {
		case run >= 2 && u <= 0xff:
			put(3, byte(run-2))
			i += run
			continue
		case run >= 2 && u&^0xff == high:
			put(3, 0x80|byte(run-2), add)
			i += run
			continue
		case u <= 0xff:
			put(0, byte(u))
		case u&^0xff == high:
			put(1, byte(u))
		default:
			put(2, byte(u), byte(u>>8))
		}
		i++
	}
	return string(out)
}

// extTimes15 gives the times of a file of RAR 2.9 to 4.x: the field of MS-DOS,
// and the record of the rest, which counts 100 ns. The record is empty if the
// field holds the whole time.
func extTimes15(modified, created, accessed time.Time) (mtime uint32, ext []byte, ok bool) {
	flags := uint16(0)
	ext = make([]byte, 2, 19)
	for i, t := range [...]time.Time{modified, created, accessed} {
		dos, good := dosTimeOf(t)
		if !good {
			return 0, nil, false
		}
		if i == 0 {
			mtime = dos
		}
		if t.IsZero() {
			continue
		}
		mode := uint16(8)
		if t.Second()%2 != 0 {
			mode |= 4
		}
		ticks := t.Nanosecond() / 100
		if ticks != 0 {
			mode |= 3
		}
		if i == 0 && mode == 8 {
			continue
		}
		flags |= mode << (12 - 4*i)
		if i > 0 {
			ext = binary.LittleEndian.AppendUint32(ext, dos)
		}
		if ticks != 0 {
			ext = append(ext, byte(ticks), byte(ticks>>8), byte(ticks>>16))
		}
	}
	if flags == 0 {
		return mtime, nil, true
	}
	binary.LittleEndian.PutUint16(ext, flags)
	return mtime, ext, true
}

// packServices packs the services of an entry of RAR 2.0 to 4.x, and hands each
// one to emit.
func (a *archive15) packServices(e *entry, emit func(m *record15, data io.ReaderAt) error) (err error) {
	if e.Owner != nil {
		m := ownerRecord15(a.opts.Format, e.Owner)
		m.mtime = e.mtime
		if err := emit(m, strings.NewReader("")); err != nil {
			return err
		}
	}
	if len(e.services) == 0 {
		return nil
	}
	s := &archive15{Writer: a.forServices(e), crypt: a.crypt, packed: &spool{s: a.store}}
	defer func() {
		if e := s.packed.Close(); err == nil {
			err = e
		}
	}()
	if s.packer, err = s.newPacker(); err != nil {
		return err
	}
	s.emit = func(_ int, m *record15, data io.ReaderAt) error { return emit(m, data) }
	return s.packer.pack((*packed15)(s), nil, nil)
}

// packServices packs the services of an entry of RAR 5, and hands each one to
// emit.
func (a *archive50) packServices(e *entry, emit func(m *member50, p payload50) error) (err error) {
	if len(e.services) == 0 {
		return nil
	}
	s := &archive50{Writer: a.forServices(e), crypt: a.crypt, packed: &spool{s: a.store}, emit: emit}
	defer func() {
		if e := s.packed.Close(); err == nil {
			err = e
		}
	}()
	if s.plan, err = s.plan50(); err != nil {
		return err
	}
	return s.pack()
}

// serviceExtra50 adds the fields of a service to an extra area.
func (e *entry) serviceExtra50(b []byte) []byte {
	if len(e.subdata) == 0 {
		return b
	}
	return appendRecord(b, extra50Subdata, e.subdata)
}

// widestMeta bounds the size of the headers and the data of the owner and the
// services of an entry. block is more than the fixed fields of a block.
func (e *entry) widestMeta(block uint64) uint64 {
	n := uint64(0)
	if e.Owner != nil {
		n += 2 * uint64(len(e.Owner.User)+len(e.Owner.Group))
	}
	for _, s := range e.services {
		n += 2*uint64(s.size) + 2*uint64(len(s.subdata)) + block
	}
	return n
}

// recordMeta adds the metadata of an entry to its header.
func (a *archive15) recordMeta(e *entry, m *record15) {
	if e.service {
		m.kind, m.host, m.extra = head15NewSub, host15Windows, e.subdata
		m.flags |= child15
		return
	}
	if e.unicode {
		m.flags |= file15Unicode
	}
	if e.Version != 0 {
		m.flags |= file15Version
	}
	if len(e.ext) != 0 {
		m.flags |= file15ExtTime
		m.extra = append(m.extra, e.ext...)
	}
}

// dictionary gives the size of the dictionary of a file.
func (f *file15) dictionary() int64 {
	if f.version < 20 || f.flags&file15Directory == file15Directory {
		return 64 << 10
	}
	return 64 << 10 << (f.flags & file15Directory >> 5)
}

// volumeNumber gives a number of a volume as an int, or -1 if it does not fit.
func volumeNumber(n uint64) int {
	if n > math.MaxInt32 {
		return -1
	}
	return int(n)
}
