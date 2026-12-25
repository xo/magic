// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates src/rar50/write/headers.rs, src/rar50/write/layout.rs,
// src/rar50/producer.rs, and the part of src/rar50/write/engine.rs for an
// archive in one piece, of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"
	"math/bits"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xo/magic/compress/rar/internal/blake2sp"
	"github.com/xo/magic/compress/rar/internal/crypto"
	"github.com/xo/magic/compress/rar/internal/pack50"
	"github.com/xo/magic/compress/rar/internal/recovery"
)

const (
	// producer names the program that made the archive, as rars does it. It
	// must stay the same, because D74 asks for the bytes of rars.
	producer     = "rars/0.13.6\nmarker-schema=1\n"
	producerName = "RARS"

	// streamedAbove is the size of a member from which rars writes the header
	// before it knows the packed size. The field of the size is then as wide
	// as the largest size that it could need.
	streamedAbove = 64 << 20
	// cipherBlock is the unit of encrypted data.
	cipherBlock = 16
)

// Records of the extra area of the main header.
const (
	main50Locator  = 1
	main50Metadata = 2
)

// Values of the locator, the metadata and the time records.
const (
	locatorQuickOpen = 1 << 0
	locatorRecovery  = 1 << 1
	metadataName     = 1 << 0
	metadataTime     = 1 << 1
	timeUnix         = 1 << 0
	timeModified     = 1 << 1
	timeNanos        = 1 << 4
	cryptCheck       = 1 << 0
	cryptMAC         = 1 << 1
)

// appendVint adds a number of a variable length to b.
func appendVint(b []byte, v uint64) []byte {
	return appendWideVint(b, v, 0)
}

// appendWideVint adds a number that takes at least width bytes.
func appendWideVint(b []byte, v uint64, width int) []byte {
	for n := 1; ; n++ {
		if v < 0x80 && n >= width {
			return append(b, byte(v))
		}
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
}

// vintWidth gives the bytes that a number takes.
func vintWidth(v uint64) int {
	return max((bits.Len64(v)+6)/7, 1)
}

// appendRecord adds a record of an extra area.
func appendRecord(b []byte, kind uint64, data []byte) []byte {
	b = appendVint(b, uint64(vintWidth(kind)+len(data)))
	b = appendVint(b, kind)
	return append(b, data...)
}

// header50 is a header to write.
type header50 struct {
	kind     uint64
	flags    uint64
	size     int64 // The size of the data, if the flags have it.
	width    int   // The least bytes of the field of the size.
	specific []byte
	extra    []byte
}

// image gives the header without encryption.
func (h *header50) image() []byte {
	b := make([]byte, 0, 32+len(h.specific)+len(h.extra))
	b = appendVint(b, h.kind)
	b = appendVint(b, h.flags)
	if h.flags&hfl50Extra != 0 {
		b = appendVint(b, uint64(len(h.extra)))
	}
	if h.flags&hfl50Data != 0 {
		b = appendWideVint(b, uint64(h.size), h.width)
	}
	b = append(b, h.specific...)
	b = append(b, h.extra...)
	out := make([]byte, 4, 7+len(b))
	out = appendVint(out, uint64(len(b)))
	out = append(out, b...)
	binary.LittleEndian.PutUint32(out, crc32.ChecksumIEEE(out[4:]))
	return out
}

// crypter50 holds the keys of a Writer with a password. Nil has none.
type crypter50 struct {
	keys    *crypto.Keys50
	salt    [16]byte
	headers bool // The headers are encrypted too.
	random  func(b []byte)
}

func newCrypter50(o *WriterOptions, random func(b []byte)) (*crypter50, error) {
	if o.Password == "" {
		return nil, nil
	}
	c := &crypter50{headers: o.EncryptHeaders, random: random}
	random(c.salt[:])
	var err error
	c.keys, err = crypto.DeriveRAR50([]byte(o.Password), &c.salt, crypto.WriteKDFCount)
	return c, err
}

// sealed tells whether the headers are encrypted.
func (c *crypter50) sealed() bool {
	return c != nil && c.headers
}

// length gives the bytes that a header takes in the archive.
func (c *crypter50) length(h *header50) int64 {
	n := int64(len(h.image()))
	if c.sealed() {
		return cipherBlock + paddedSize(n)
	}
	return n
}

// seal gives the header as the archive holds it.
func (c *crypter50) seal(h *header50) ([]byte, error) {
	b := h.image()
	if !c.sealed() {
		return b, nil
	}
	out := make([]byte, cipherBlock+paddedSize(int64(len(b))))
	iv := (*[cipherBlock]byte)(out)
	c.random(iv[:])
	copy(out[cipherBlock:], b)
	return out, crypto.NewRAR50(&c.keys.Key, iv).Encrypt(out[cipherBlock:])
}

// head gives the encryption header, or nothing.
func (c *crypter50) head() []byte {
	if !c.sealed() {
		return nil
	}
	b := appendVint(nil, 0)
	b = appendVint(b, cryptCheck)
	b = append(b, crypto.WriteKDFCount)
	b = append(b, c.salt[:]...)
	check := c.keys.CheckRecord()
	h := header50{kind: head50Crypt, specific: append(b, check[:]...)}
	return h.image()
}

// fileCrypt is the encryption of one member.
type fileCrypt struct {
	*crypter50
	iv [16]byte
}

// file starts the encryption of a member, or gives nil without a password.
func (c *crypter50) file() *fileCrypt {
	if c == nil {
		return nil
	}
	f := &fileCrypt{crypter50: c}
	c.random(f.iv[:])
	return f
}

// record adds the encryption record of a member to an extra area.
func (f *fileCrypt) record(b []byte, flags uint64) []byte {
	r := appendVint(nil, 0)
	r = appendVint(r, flags)
	r = append(r, crypto.WriteKDFCount)
	r = append(r, f.salt[:]...)
	r = append(r, f.iv[:]...)
	check := f.keys.CheckRecord()
	return appendRecord(b, extra50Crypt, append(r, check[:]...))
}

// writer encrypts what goes to w. Close pads the last block.
func (f *fileCrypt) writer(w io.Writer) *crypto.Writer {
	iv := f.iv
	return crypto.NewWriter(w, crypto.NewRAR50(&f.keys.Key, &iv))
}

// paddedSize gives the size of n bytes of data with encryption.
func paddedSize(n int64) int64 {
	return (n + cipherBlock - 1) &^ (cipherBlock - 1)
}

// member50 is what the header of a file says.
type member50 struct {
	*entry
	noCRC    bool // The hash is the only checksum.
	unpacked int64
	crc      uint32
	sum      []byte // The BLAKE2sp hash, or nil.
	info     uint64
	crypt    *fileCrypt
}

func newMember50(e *entry, crypt *fileCrypt, info uint64) *member50 {
	m := &member50{entry: e, unpacked: e.size, crc: e.crc32, info: info, crypt: crypt}
	if e.Link != LinkNone {
		m.unpacked = e.UnpackedSize
	}
	if e.hash != nil && e.Link == LinkNone {
		// A link has no data to hash.
		m.sum = e.hash.Sum(nil)
	}
	if crypt != nil {
		m.crc = crypt.keys.MACCRC32(m.crc)
		if m.sum != nil {
			sum := crypt.keys.MACHash([blake2sp.Size]byte(m.sum))
			m.sum = sum[:]
		}
	}
	return m
}

// fragmentSums holds the checksums of a part of a member that goes on in the
// next volume. They are over the bytes in the volume.
type fragmentSums struct {
	crc uint32
	sum []byte
}

// header makes the header of the member, or of a part of it if sums is not nil.
func (m *member50) header(size int64, sums *fragmentSums) *header50 {
	if m.copied != nil {
		return m.copied.k50.header(m, size, sums)
	}
	h := &header50{kind: head50File, flags: hfl50Data, size: size}
	if m.service {
		h.kind, h.flags = head50Service, hfl50Data|hfl50Child
	}
	crc, sum := m.crc, m.sum
	if sums != nil {
		crc, sum = sums.crc, sums.sum
	}
	if m.crypt != nil {
		flags := uint64(cryptCheck | cryptMAC)
		if sums != nil {
			// The checksums of a part are plain.
			flags = cryptCheck
		}
		h.extra = m.crypt.record(h.extra, flags)
	}
	if sum != nil {
		h.extra = appendRecord(h.extra, extra50Hash, append(appendVint(nil, 0), sum...))
	}
	mtime, record := fileTimes50(&m.FileHeader)
	if record != nil {
		h.extra = appendRecord(h.extra, extra50Time, record)
	}
	if m.Version != 0 {
		h.extra = appendRecord(h.extra, extra50Version, appendVint(appendVint(nil, 0), m.Version))
	}
	if kind := redirKind50(m.Link); kind != 0 {
		target := encodeName50(m.Linkname)
		r := appendVint(nil, kind)
		r = appendVint(r, m.linkFlags50())
		r = appendVint(r, uint64(len(target)))
		h.extra = appendRecord(h.extra, extra50Redir, append(r, target...))
	}
	h.extra = m.serviceExtra50(appendOwner50(h.extra, m.Owner))
	if len(h.extra) != 0 {
		h.flags |= hfl50Extra
	}
	host, attr := m.attributes50()
	f := fileFields{
		name: m.name, unpacked: m.unpacked, crc: crc, attr: attr, mtime: mtime, info: m.info, host: host,
		dir: m.isDir50(), noCRC: m.noCRC,
	}
	h.specific = f.image()
	return h
}

// fileFields are the fields of a file header or a service header.
type fileFields struct {
	name     string
	unpacked int64
	crc      uint32
	attr     uint64
	mtime    []byte // 4 bytes, or none.
	info     uint64
	host     uint64
	dir      bool
	noCRC    bool
	// flags are the flags of a copy, if kept is set.
	flags uint64
	kept  bool
}

func (f *fileFields) image() []byte {
	flags := uint64(file50CRC32)
	if f.noCRC {
		flags = 0
	}
	if f.dir {
		flags |= file50Directory
	}
	if len(f.mtime) != 0 {
		flags |= file50Mtime
	}
	if f.kept {
		flags = f.flags
	}
	b := appendVint(nil, flags)
	b = appendVint(b, uint64(f.unpacked))
	b = appendVint(b, f.attr)
	b = append(b, f.mtime...)
	if flags&file50CRC32 != 0 {
		b = binary.LittleEndian.AppendUint32(b, f.crc)
	}
	b = appendVint(b, f.info)
	b = appendVint(b, f.host)
	b = appendVint(b, uint64(len(f.name)))
	return append(b, f.name...)
}

// service50 makes the header of a stored service block, such as a comment.
func service50(name string, size int64, crc uint32, subdata []byte) *header50 {
	f := fileFields{name: name, unpacked: size, crc: crc}
	return &header50{
		kind: head50Service, flags: hfl50Extra | hfl50Data, size: size, specific: f.image(),
		extra: appendRecord(nil, extra50Subdata, subdata),
	}
}

// rebuilt50 makes the header of a service that holds data about the bytes of
// the archive. Its flag tells a program that changes the archive to drop the
// service. rar sets it, and rars does not (D76).
func rebuilt50(name string, size int64, crc uint32, subdata []byte) *header50 {
	h := service50(name, size, crc, subdata)
	h.flags |= hfl50SkipUnknown
	return h
}

// prepare50 checks what the format can hold of an entry.
func (w *Writer) prepare50(e *entry) error {
	for _, t := range [...]time.Time{e.Modified, e.Created, e.Accessed} {
		if !t.IsZero() && !filetimeFits(t) {
			return fault(ErrOption, "a time of a file is out of range")
		}
	}
	if e.Link == LinkNone {
		return nil
	}
	if e.Linkname == "" || strings.ContainsRune(e.Linkname, 0) {
		return fault(ErrOption, "the target of a link is empty or has a zero byte")
	}
	host, _ := e.attributes50()
	switch e.Link {
	case LinkSymlink:
		if host != host50Unix && e.HostOS != HostUnknown {
			return fault(ErrOption, "a symbolic link of Unix has attributes of Windows")
		}
		e.UnpackedSize = int64(len(e.Linkname))
	case LinkWinSymlink, LinkJunction:
		if host == host50Unix {
			return fault(ErrOption, "a link of Windows has attributes of Unix")
		}
		e.UnpackedSize = int64(len(e.Linkname))
	case LinkHard, LinkCopy:
		size, ok := w.sizes[e.Linkname]
		if !ok || e.Dir {
			return fault(ErrOption, "the target of a link is not an earlier file")
		}
		e.UnpackedSize = size
		w.sizes[e.Name] = size
	default:
		return fault(ErrOption, "an unknown kind of link")
	}
	return nil
}

// The systems of RAR 5, and the bits of the attributes.
const (
	host50Windows = 0
	host50Unix    = 1

	attrDir     = 0x10
	attrArchive = 0x20
	attrLink    = 0x400

	modeType    = 0o170000
	modeRegular = 0o100000
	modeDir     = 0o040000
	modeSymlink = 0o120000
	modePerm    = 0o7777
)

// attributes50 gives the system and the attributes that the header holds.
func (e *entry) attributes50() (host, attr uint64) {
	attr = e.Attributes
	unix := e.unix()
	switch {
	case e.Link == LinkSymlink:
		if attr&modePerm == 0 {
			attr = 0o777
		}
		return host50Unix, attr&modePerm | modeSymlink
	case e.Link == LinkHard || e.Link == LinkCopy:
		if unix {
			return host50Unix, attr&modePerm | modeRegular
		}
		return host50Windows, attr &^ (attrDir | attrLink)
	case unix && e.Dir:
		return host50Unix, attr&modePerm | modeDir
	case unix && attr&modeType == 0:
		return host50Unix, attr | modeRegular
	case unix:
		return host50Unix, attr
	case e.HostOS == HostUnknown && attr == 0 && !e.Dir:
		attr = attrArchive
	}
	attr &^= attrDir
	if e.Dir {
		attr |= attrDir
	}
	if e.Link != LinkNone {
		attr |= attrLink
	}
	return host50Windows, attr
}

// isDir50 tells whether the header has the flag of a directory. A symbolic link
// of Unix to a directory does not.
func (e *entry) isDir50() bool {
	return e.Dir && e.Link != LinkSymlink
}

// linkFlags50 gives the flags of a link: 1 for one to a directory.
func (e *entry) linkFlags50() uint64 {
	if e.Dir || e.LinkDir || e.Link == LinkJunction {
		return 1
	}
	return 0
}

// redirKind50 gives the number of a kind of link in RAR 5.
func redirKind50(k LinkKind) uint64 {
	switch k {
	case LinkSymlink:
		return 1
	case LinkWinSymlink:
		return 2
	case LinkJunction:
		return 3
	case LinkHard:
		return 4
	case LinkCopy:
		return 5
	}
	return 0
}

// encodeName50 gives a name as RAR 5 holds it. A name of Unix that is not
// UTF-8 has a mark, and a private character for each byte above 127.
func encodeName50(name string) string {
	const mark = '\ufffe'
	if utf8.ValidString(name) && !strings.ContainsRune(name, mark) {
		return name
	}
	b := utf8.AppendRune(nil, mark)
	for i := range len(name) {
		if name[i] < utf8.RuneSelf {
			b = append(b, name[i])
		} else {
			b = utf8.AppendRune(b, 0xe000+rune(name[i]))
		}
	}
	return string(b)
}

// decodeName50 undoes encodeName50.
func decodeName50(name string) string {
	const mark = '\ufffe'
	if !utf8.ValidString(name) || !strings.ContainsRune(name, mark) {
		return name
	}
	b := make([]byte, 0, len(name))
	for _, r := range name {
		switch {
		case r == mark:
		case r >= 0xe080 && r <= 0xe0ff:
			b = append(b, byte(r))
		default:
			b = utf8.AppendRune(b, r)
		}
	}
	return string(b)
}

// filetimeEpoch is the start of the time of Unix, in seconds of the time of
// Windows.
const filetimeEpoch = 11644473600

// filetimeFits tells whether a header can hold a time.
func filetimeFits(t time.Time) bool {
	s := t.Unix()
	return s >= -filetimeEpoch && s < math.MaxInt64/10_000_000-filetimeEpoch
}

// filetimeOf gives a time in the unit of Windows. It drops what is less than
// 100 ns.
func filetimeOf(t time.Time) uint64 {
	return uint64(t.Unix()+filetimeEpoch)*1e7 + uint64(t.Nanosecond()/100)
}

// fileTimes50 gives the time of a file for the header, and the record for its
// extra area. Either can be nil. A time in whole seconds goes in the header.
func fileTimes50(h *FileHeader) (mtime, record []byte) {
	le := binary.LittleEndian
	unix := func(t time.Time) bool { return t.IsZero() || t.Unix() >= 0 && t.Unix() <= math.MaxUint32 }
	if h.Created.IsZero() && h.Accessed.IsZero() && unix(h.Modified) {
		if h.Modified.IsZero() {
			return nil, nil
		}
		mtime = le.AppendUint32(nil, uint32(h.Modified.Unix()))
		if h.Modified.Nanosecond() == 0 {
			return mtime, nil
		}
		record = append([]byte{timeUnix | timeModified | timeNanos}, mtime...)
		return nil, le.AppendUint32(record, uint32(h.Modified.Nanosecond()))
	}
	times := [...]time.Time{h.Modified, h.Created, h.Accessed}
	record = []byte{0}
	if unix(h.Modified) && unix(h.Created) && unix(h.Accessed) {
		record[0] = timeUnix | timeNanos
	}
	var nanos []byte
	for i, t := range times {
		if t.IsZero() {
			continue
		}
		record[0] |= timeModified << i
		if record[0]&timeUnix == 0 {
			record = le.AppendUint64(record, filetimeOf(t))
			continue
		}
		record = le.AppendUint32(record, uint32(t.Unix()))
		nanos = le.AppendUint32(nanos, uint32(t.Nanosecond()))
	}
	return nil, append(record, nanos...)
}

// layout50 is what the main header of an archive or a volume depends on. The
// main header holds the offsets of the blocks after the files, and so its size
// depends on them.
type layout50 struct {
	crypt     *crypter50
	head      []byte // The signature and the encryption header.
	sfx       []byte // The program before the archive. The recovery record protects it.
	flags     uint64
	volume    int
	metadata  []byte // The record of the name and the time, or nil.
	recovery  int
	quickOpen int64 // The size of the quick-open records, or -1 for none.
	// The least widths of the two offsets.
	quickOpenWidth, recoveryWidth int
}

// settled50 is a layout with its offsets.
type settled50 struct {
	main *header50
	// size is the size of the main header, and record is where the recovery
	// record starts in the archive.
	size, record int64
}

// header makes the main header for two offsets. The offset of the quick-open
// record is -1 for none.
func (l *layout50) header(quickOpen, record int64) *header50 {
	specific := appendVint(nil, l.flags)
	if l.volume > 0 {
		specific = appendVint(specific, uint64(l.volume))
	}
	flags := uint64(0)
	var fields []byte
	if quickOpen < 0 && l.metadata != nil {
		quickOpen = 0
	}
	if quickOpen >= 0 {
		flags |= locatorQuickOpen
		fields = appendWideVint(fields, uint64(quickOpen), l.quickOpenWidth)
	}
	if l.recovery > 0 {
		flags |= locatorRecovery
		fields = appendWideVint(fields, uint64(record), l.recoveryWidth)
	}
	var extra []byte
	if flags != 0 {
		extra = appendRecord(nil, main50Locator, append(appendVint(nil, flags), fields...))
	}
	extra = append(extra, l.metadata...)
	h := &header50{kind: head50Main, specific: specific, extra: extra}
	if len(extra) != 0 {
		h.flags = hfl50Extra
	}
	return h
}

// settle finds the offsets for a number of bytes between the main header and
// the blocks after the files. Every round makes the offsets larger or ends.
func (l *layout50) settle(body int64) settled50 {
	quickOpen, record, block := int64(-1), int64(0), int64(0)
	if l.quickOpen >= 0 {
		quickOpen = 0
		h, size := l.crypt.quickOpen(l.quickOpen, 0, nil)
		block = l.crypt.length(h) + size
	}
	for {
		h := l.header(quickOpen, record)
		size := l.crypt.length(h)
		// The offsets count from the main header.
		at := size + body
		if (quickOpen < 0 || quickOpen == at) && (l.recovery == 0 || record == at+block) {
			return settled50{main: h, size: size, record: int64(len(l.head)) + at + block}
		}
		if quickOpen >= 0 {
			quickOpen = at
		}
		record = at + block
	}
}

// recoverySize gives the size of the recovery record with its header, for the
// bytes of the archive before it. It gives false if the format cannot hold such
// a record.
func (l *layout50) recoverySize(protected int64) (int64, bool) {
	plan, err := recovery.PlanRecord(int64(len(l.sfx))+protected, l.recovery)
	if err != nil {
		return 0, false
	}
	size, err := plan.PayloadSize()
	if err != nil {
		return 0, false
	}
	h := rebuilt50("RR", size, 0, appendVint(nil, uint64(l.recovery)))
	return l.crypt.length(h) + size, true
}

// quickOpen makes the header of a quick-open record of size bytes, and gives
// the size of its data. The data is encrypted if the headers are.
func (c *crypter50) quickOpen(size int64, crc uint32, crypt *fileCrypt) (*header50, int64) {
	if !c.sealed() {
		return rebuilt50("QO", size, crc, nil), size
	}
	if crypt == nil {
		crypt = &fileCrypt{crypter50: c}
	}
	size = paddedSize(size)
	h := rebuilt50("QO", size, c.keys.MACCRC32(crc), nil)
	h.extra = crypt.record(h.extra, cryptCheck|cryptMAC)
	return h, size
}

// archive50 is an archive of RAR 5 or RAR 7 that a Writer writes.
type archive50 struct {
	*Writer
	crypt  *crypter50
	head   []byte // The signature and the encryption header.
	plan   pack50.Options
	emit   func(m *member50, p payload50) error
	volume func() (now, began int) // As in grouper.

	packed *spool // What the current member packed to, encrypted.
	coded  int64  // The bytes that it packed to so far.
	file   *fileCrypt
	cipher *crypto.Writer
}

// payload50 is the data of a member as the archive holds it.
type payload50 struct {
	data   io.ReaderAt
	size   int64
	header header50 // Only the width of the size field.
	least  int64    // The least size of the header.
}

// write50 packs the files, and writes the archive.
func (w *Writer) write50() (err error) {
	a := &archive50{Writer: w, packed: &spool{s: w.store}}
	defer func() {
		if e := a.packed.Close(); err == nil {
			err = e
		}
	}()
	if a.crypt, err = newCrypter50(&w.opts, w.random); err != nil {
		return cryptError(err)
	}
	a.head = append([]byte(sig50), a.crypt.head()...)
	if a.plan, err = w.plan50(); err != nil {
		return err
	}
	if w.volumes != nil {
		return a.writeVolumes()
	}
	return a.writeOne()
}

// plan50 gives the options of the packers of RAR 5. Every group has the
// dictionary that fits the largest one.
func (w *Writer) plan50() (pack50.Options, error) {
	o := pack50.Options{
		Level: w.opts.Level, V7: w.opts.Format == RAR70, Dict: w.opts.Dictionary, Solid: w.opts.Solid,
	}
	if w.opts.Store {
		o.Level = 0
	}
	w.opts.filter50(&o)
	p, err := pack50.New(o, []int64{w.content()})
	if err != nil {
		return o, &faultError{kind: ErrOption, err: err}
	}
	o.Dict, o.Gang = p.Dict(), w.gang
	return o, nil
}

// pack packs every member, and hands each one to a.emit, with its services after
// it.
func (a *archive50) pack() error {
	emit := a.emit
	a.emit = func(m *member50, p payload50) error {
		if err := emit(m, p); err != nil {
			return err
		}
		return a.packServices(m.entry, emit)
	}
	out := (*packed50)(a)
	g := &grouper{Writer: a.Writer, volume: a.volume, keep: a.emitCopy}
	g.pack = func(members []int, after *File, next func(i int) error) error {
		p, err := a.newPacker50(a.plan, members)
		if err == nil && after != nil {
			p, err = a.goOn(p, members, after)
		}
		if err != nil {
			return err
		}
		return a.packGroup50(p, members, out, next)
	}
	g.store = func(i int, follows bool) error {
		// rar gives such a file no dictionary, and the mark of a solid stream
		// if there is one before it.
		r := pack50.Result{Store: true}
		if a.opts.Solid && follows {
			r.Info = info50Solid
		}
		return out.Close(i, r)
	}
	return g.run()
}

// packed50 takes the packed data of the members.
type packed50 archive50

// begin starts the encryption of a member.
func (a *packed50) begin(e *entry) {
	a.packed.truncate(0)
	a.coded = 0
	a.file = nil
	if a.sealed(e) {
		a.file = a.crypt.file()
		a.cipher = a.file.writer(a.packed)
	}
}

// mayStore tells whether the members can be stored after all. A member with a
// named filter is packed even if it grows, as in rars.
func (a *packed50) mayStore() bool {
	return !a.opts.Solid && !a.opts.Filter.named()
}

func (a *packed50) Write(i int, b []byte) error {
	e := a.entries[i]
	if a.coded == 0 {
		a.begin(e)
	}
	a.coded += int64(len(b))
	if a.mayStore() && a.coded >= e.size {
		return nil // The member will be stored.
	}
	if a.file != nil {
		_, err := a.cipher.Write(b)
		return err
	}
	_, err := a.packed.Write(b)
	return err
}

func (a *packed50) Close(i int, r pack50.Result) error {
	e := a.entries[i]
	if e.raw() {
		if e.Dir {
			// rars writes a directory anew, with the dictionary of the archive.
			e.copied.k50.info = r.Info
		}
		return (*archive50)(a).emitCopy(i)
	}
	if a.coded == 0 {
		a.begin(e)
	}
	streamed := a.coded != 0 && e.size > streamedAbove
	a.coded = 0
	p := payload50{data: a.packed}
	if r.Store {
		p.data, p.size = io.NewSectionReader(a.input, e.off, e.size), e.size
		if a.file != nil {
			// The packed data had the same IV, but nobody ever sees it.
			a.packed.truncate(0)
			a.cipher = a.file.writer(a.packed)
			if err := a.input.writeTo(a.cipher, e.off, e.size); err != nil {
				return err
			}
			p.data = a.packed
		}
	}
	if a.file != nil {
		if err := a.cipher.Close(); err != nil {
			return err
		}
	}
	if p.data == io.ReaderAt(a.packed) {
		p.size = a.packed.size
	}
	m := newMember50(e, a.file, r.Info)
	m.noCRC = a.opts.NoCRC32
	if streamed && a.volumes == nil {
		width := a.streamedWidth(e.size)
		if r.Store {
			// The header takes the place of the one of the packed data.
			first := *m
			first.info |= uint64(a.opts.Level) << 7
			h := first.header(p.size, nil)
			h.width = width
			p.least = a.crypt.length(h)
		} else {
			p.header.width = width
		}
	}
	return a.emit(m, p)
}

// streamedWidth gives the bytes that the field of the packed size takes in a
// header that goes before its data.
func (a *packed50) streamedWidth(size int64) int {
	most := uint64(size)
	if !a.mayStore() {
		most = pack50.PackedMost(size)
	}
	if a.file != nil {
		most = (most + cipherBlock - 1) &^ (cipherBlock - 1)
	}
	return vintWidth(most)
}

// service is a service block with its data.
type service struct {
	header *header50
	data   []byte
	listed bool // The quick-open record lists it.
}

// producerBlock names the program that made the archive.
func producerBlock() service {
	f := fileFields{name: producerName, unpacked: int64(len(producer)), crc: crc32.ChecksumIEEE([]byte(producer))}
	return service{data: []byte(producer), header: &header50{
		kind: head50Service, flags: hfl50Data | hfl50SkipUnknown, size: int64(len(producer)), specific: f.image(),
	}}
}

// commentBlock makes the block of a comment. It is encrypted if the headers
// are.
func (a *archive50) commentBlock(comment string) (service, error) {
	data := []byte(comment)
	crc := crc32.ChecksumIEEE(data)
	if !a.crypt.sealed() {
		return service{header: service50("CMT", int64(len(data)), crc, nil), data: data}, nil
	}
	f := a.crypt.file()
	h := service50("CMT", int64(len(data)), f.keys.MACCRC32(crc), nil)
	h.extra = f.record(h.extra, cryptCheck|cryptMAC)
	iv := f.iv
	data = append(data, make([]byte, paddedSize(int64(len(data)))-int64(len(data)))...)
	h.size = int64(len(data))
	return service{header: h, data: data}, crypto.NewRAR50(&f.keys.Key, &iv).Encrypt(data)
}

// mainFlags gives the flags of the main header that volumes have too.
func (a *archive50) mainFlags() uint64 {
	flags := uint64(0)
	if a.solid {
		flags |= main50Solid
	}
	if a.opts.Recovery > 0 {
		flags |= main50Recovery
	}
	if a.opts.Lock {
		flags |= main50Locked
	}
	return flags
}

// metadata gives the record of a name of the archive and of its time, or nil if
// the archive has neither.
func (a *archive50) metadata(name string) []byte {
	if name == "" && a.opts.Created.IsZero() {
		return nil
	}
	var b []byte
	if name != "" {
		b = appendVint(b, metadataName|metadataTime)
		b = appendVint(b, uint64(len(name)))
		b = append(b, name...)
	} else {
		b = appendVint(b, metadataTime)
	}
	created := a.opts.Created
	if created.IsZero() {
		created = time.Now()
	}
	return appendRecord(nil, main50Metadata, binary.LittleEndian.AppendUint64(b, filetimeOf(created)))
}

// layout makes the layout of an archive in one piece.
func (a *archive50) layout() *layout50 {
	l := &layout50{
		crypt: a.crypt, head: a.head, sfx: a.opts.SFX, flags: a.mainFlags(), recovery: a.opts.Recovery, quickOpen: -1,
	}
	l.metadata = a.metadata(a.opts.Name)
	// The offsets are as wide as they could need to be. rars writes the main
	// header first, and fills them in later.
	reserve := a.opts.Recovery > 0 && !a.opts.Store
	if a.opts.QuickOpen {
		l.quickOpen = 0
	}
	if !a.opts.QuickOpen && !reserve {
		return l
	}
	l.quickOpenWidth, l.recoveryWidth = 10, 10
	widest := a.widestBody(uint64(l.settle(0).size))
	l.quickOpenWidth, l.recoveryWidth = 0, 0
	if a.opts.QuickOpen {
		l.quickOpenWidth = vintWidth(widest)
	}
	if reserve {
		l.recoveryWidth = vintWidth(2 * widest)
	}
	return l
}

// widestBody bounds the end of the files in the archive. A member can grow when
// it is packed, so its size counts twice.
func (a *archive50) widestBody(main uint64) uint64 {
	const block = 1024 // More than the fixed fields of a block.
	n := main + block
	if a.opts.Comment != "" {
		n += 2*uint64(len(a.opts.Comment)) + block
	}
	for _, e := range a.entries {
		n += 2*uint64(e.size) + 2*uint64(len(e.name)) + block
		if e.Link != LinkNone {
			n += 2 * uint64(len(encodeName50(e.Linkname)))
		}
		n += e.widerCopy()
		if e.Comment != "" {
			n += 2*uint64(len("CMT")) + 2*uint64(len(e.Comment)) + block
		}
		n += e.widestMeta(block)
	}
	return n
}

// body50 takes the blocks between the main header and the end of an archive.
type body50 struct {
	w     io.Writer
	size  int64
	spool *spool // Where w writes to, if the main header waits for the body.
}

func (b *body50) Write(p []byte) (int, error) {
	n, err := b.w.Write(p)
	b.size += int64(n)
	return n, err //nolint:wrapcheck // the error of the reader or the output, as it is
}

// span is a header in the body.
type span struct {
	at   int64
	size int
}

// writeOne writes an archive in one piece.
func (a *archive50) writeOne() (err error) {
	l := a.layout()
	body := &body50{w: a.out}
	if l.recovery > 0 || a.opts.QuickOpen {
		body.spool = &spool{s: a.store}
		body.w = body.spool
		defer func() {
			if e := body.spool.Close(); err == nil {
				err = e
			}
		}()
	} else if err := a.writeHead(l.settle(0)); err != nil {
		return err
	}
	var listed []span
	put := func(h *header50, list bool) error {
		b, err := a.crypt.seal(h)
		if err != nil {
			return err
		}
		if list && a.opts.QuickOpen {
			listed = append(listed, span{body.size, len(b)})
		}
		_, err = body.Write(b)
		return err
	}
	putService := func(s service) error {
		if err := put(s.header, s.listed); err != nil {
			return err
		}
		_, err := body.Write(s.data)
		return err
	}
	// UnRAR reads encrypted headers from the quick-open record only if a file
	// comes right after the main header.
	producerLast := a.crypt.sealed() && a.opts.QuickOpen
	if !producerLast {
		if err := putService(producerBlock()); err != nil {
			return err
		}
	}
	if a.opts.Comment != "" {
		s, err := a.commentBlock(a.opts.Comment)
		if err != nil {
			return err
		}
		s.listed = !a.crypt.sealed() && a.opts.QuickOpenAbove == 0
		if err := putService(s); err != nil {
			return err
		}
	}
	a.emit = func(m *member50, p payload50) error {
		h := m.header(p.size, nil)
		h.width = p.header.width
		for a.crypt.length(h) < p.least {
			h.width = max(h.width, 1) + 1
		}
		if err := put(h, a.lists(p.size)); err != nil {
			return err
		}
		if _, err := io.Copy(body, io.NewSectionReader(p.data, 0, p.size)); err != nil {
			return err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
		for _, c := range m.trail() {
			if err := put(c.member.header(c.size, nil), false); err != nil {
				return err
			}
			if _, err := io.Copy(body, io.NewSectionReader(c.data, 0, c.size)); err != nil {
				return err //nolint:wrapcheck // the error of the reader or the output, as it is
			}
		}
		if m.Comment == "" {
			return nil
		}
		s, err := a.commentBlock(m.Comment)
		if err != nil {
			return err
		}
		return putService(s)
	}
	if err := a.pack(); err != nil {
		return err
	}
	if producerLast {
		if err := putService(producerBlock()); err != nil {
			return err
		}
	}
	if body.spool != nil {
		end := body.size
		switch {
		case !a.opts.QuickOpen:
		case len(listed) == 0 && a.opts.QuickOpenAbove > 0:
			l.quickOpen = -1 // Every file is too small for the record.
		default:
			if l.quickOpen, err = a.writeQuickOpen(body, listed, 0); err != nil {
				return err
			}
		}
		s := l.settle(end)
		head, err := a.sealHead(s)
		if err != nil {
			return err
		}
		if l.recovery > 0 {
			if err := a.writeRecovery(l, head, body); err != nil {
				return err
			}
		}
		if _, err := a.out.Write(head); err != nil {
			return err //nolint:wrapcheck // the error of the output, as it is
		}
		if err := body.spool.writeTo(a.out, 0, body.size); err != nil {
			return err
		}
	}
	return a.writeEnd(a.out, 0)
}

// sealHead gives everything up to the end of the main header.
func (a *archive50) sealHead(s settled50) ([]byte, error) {
	b, err := a.crypt.seal(s.main)
	return append(a.head[:len(a.head):len(a.head)], b...), err
}

func (a *archive50) writeHead(s settled50) error {
	b, err := a.sealHead(s)
	if err != nil {
		return err
	}
	_, err = a.out.Write(b)
	return err //nolint:wrapcheck // the error of the output, as it is
}

// writeEnd writes the end header.
func (a *archive50) writeEnd(w io.Writer, flags uint64) error {
	b, err := a.crypt.seal(&header50{kind: head50End, specific: appendVint(nil, flags)})
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err //nolint:wrapcheck // the error of the output, as it is
}

// lists tells whether the quick-open record has the header of size bytes of
// packed data.
func (a *archive50) lists(size int64) bool {
	return a.opts.QuickOpen && (a.opts.QuickOpenAbove == 0 || size > a.opts.QuickOpenAbove)
}

// quickOpenEntries writes the records of the quick-open block: a copy of each
// listed header, and how far before the block it is. That number takes at least
// width bytes.
func quickOpenEntries(w io.Writer, body *spool, end int64, listed []span, width int) error {
	for _, s := range listed {
		header := make([]byte, s.size)
		if _, err := body.ReadAt(header, s.at); err != nil {
			return err
		}
		b := appendVint(nil, 0)
		b = appendWideVint(b, uint64(end-s.at), width)
		b = appendVint(b, uint64(s.size))
		out := appendVint(make([]byte, 4), uint64(len(b)+len(header)))
		out = append(append(out, b...), header...)
		binary.LittleEndian.PutUint32(out, crc32.ChecksumIEEE(out[4:]))
		if _, err := w.Write(out); err != nil {
			return err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
	}
	return nil
}

// crcCounter counts what is written, and gives its CRC32.
type crcCounter struct {
	crc  uint32
	size int64
}

func (c *crcCounter) Write(p []byte) (int, error) {
	c.crc = crc32.Update(c.crc, crc32.IEEETable, p)
	c.size += int64(len(p))
	return len(p), nil
}

// writeQuickOpen adds the quick-open block to the body, and gives the size of
// its records.
func (a *archive50) writeQuickOpen(body *body50, listed []span, width int) (int64, error) {
	end := body.size
	var c crcCounter
	if err := quickOpenEntries(&c, body.spool, end, listed, width); err != nil {
		return 0, err
	}
	size := c.size
	var crypt *fileCrypt
	if a.crypt.sealed() {
		_, _ = c.Write(make([]byte, paddedSize(size)-size)) // It never fails.
		crypt = a.crypt.file()
	}
	h, _ := a.crypt.quickOpen(size, c.crc, crypt)
	b, err := a.crypt.seal(h)
	if err != nil {
		return 0, err
	}
	if _, err := body.Write(b); err != nil {
		return 0, err
	}
	if crypt == nil {
		return size, quickOpenEntries(body, body.spool, end, listed, width)
	}
	w := crypt.writer(body)
	if err := quickOpenEntries(w, body.spool, end, listed, width); err != nil {
		return 0, err
	}
	return size, w.Close()
}

// archiveBytes reads the start of an archive, whose body is still in a spool.
type archiveBytes struct {
	head []byte
	body *spool
}

func (a *archiveBytes) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	if off < int64(len(a.head)) {
		n = copy(p, a.head[off:])
		if n == len(p) {
			return n, nil
		}
	}
	m, err := a.body.ReadAt(p[n:], off+int64(n)-int64(len(a.head)))
	return n + m, err
}

// writeRecovery adds the recovery record to the body. It protects everything
// before itself, and so the program before the archive too, as rar does.
func (a *archive50) writeRecovery(l *layout50, head []byte, body *body50) error {
	head = slices.Concat(l.sfx, head)
	protected := int64(len(head)) + body.size
	plan, err := recovery.PlanRecord(protected, l.recovery)
	if err != nil {
		return &faultError{kind: ErrOption, err: err}
	}
	size, err := plan.PayloadSize()
	if err != nil {
		return &faultError{kind: ErrOption, err: err}
	}
	header := func(crc uint32) *header50 {
		return rebuilt50("RR", size, crc, appendVint(nil, uint64(l.recovery)))
	}
	// The header holds the checksum of the data, so it is written again after
	// the data. Its size stays the same.
	at := body.size
	if _, err := body.Write(make([]byte, l.crypt.length(header(0)))); err != nil {
		return err
	}
	o := recovery.EncodeOptions{Memory: max(a.store.free, spoolChunk)}
	if plan.RecoveryShards*plan.GroupSize > o.Memory {
		f, err := a.store.file()
		if err != nil {
			return err
		}
		defer f.Close() //nolint:errcheck // The file held only the parity, which is written.
		o.Scratch = f
	}
	written, err := recovery.EncodeRecord(body, &archiveBytes{head, body.spool}, protected, plan, o)
	if err != nil {
		return err
	}
	b, err := l.crypt.seal(header(written.CRC32))
	if err != nil {
		return err
	}
	return body.spool.patch(b, at)
}
