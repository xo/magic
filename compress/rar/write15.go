// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates the archive writer of src/rar15_40/write.rs, and
// src/rar15_40/write/recovery.rs, of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: it locks archives
// (D75), and it writes headers with comments that rar accepts (D76).

package rar

import (
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/xo/magic/compress/rar/internal/crypto"
	"github.com/xo/magic/compress/rar/internal/pack"
	"github.com/xo/magic/compress/rar/internal/recovery"
)

// Values of the headers that only the writer needs.
const (
	skip15       = 0x4000 // A reader may skip a block that it does not know.
	end15RevSize = 0x0004 // The end header has 7 bytes for a recovery volume.
	host15DOS    = 0
	host15Unix   = 3
	file15Size   = 32 // A file header without its name.
	method15Best = 0x33
	dict15128K   = 1 << 5

	// maxComment15 is the longest comment. Its header has a field of 16 bits
	// for the size.
	maxComment15 = math.MaxUint16 - comment15Size
	fit15Size    = 3 // The bytes that fitSum15 sets.
)

// packFormat gives the format for the packer.
func (f Format) packFormat() pack.Format {
	switch f {
	case RAR13:
		return pack.RAR14
	case RAR15:
		return pack.RAR15
	case RAR20:
		return pack.RAR20
	}
	return pack.RAR29
}

// packOptions gives the options of the packer of RAR 1.3 to 4.x.
func (o *WriterOptions) packOptions(volumes bool) pack.Options {
	p := pack.Options{
		Format: o.Format.packFormat(), Level: o.Level, Solid: o.Solid, Volumes: volumes, Dict: o.Dictionary,
	}
	switch {
	case o.Store:
		p.Level = 0
	case o.Level == 0:
		p.Level = pack.DefaultLevel
	}
	o.filter15(&p)
	return p
}

// prepare15 checks the header of an entry of RAR 1.3 to 4.x.
func (w *Writer) prepare15(e *entry) error {
	name := strings.ReplaceAll(e.Name, `\`, "/")
	if strings.HasPrefix(name, "/") || len(name) >= 2 && name[1] == ':' && isLetter(name[0]) {
		return fault(ErrOption, "the name of a file is not relative")
	}
	most := math.MaxUint16 - file15Size
	if w.opts.Format == RAR13 {
		most = math.MaxUint8
	}
	switch {
	case len(e.name) > most:
		return fault(ErrOption, "the name of a file is too long")
	case (w.opts.Format < RAR29 || e.Comment != "") && (!e.Created.IsZero() || !e.Accessed.IsZero()):
		return fault(ErrOption, "the format, or a file with a comment in it, has only the time of the last change")
	case len(e.Comment) > maxComment15:
		return fault(ErrOption, "the comment of a file is too long")
	case e.Comment != "" && w.opts.EncryptHeaders:
		return fault(ErrOption, "encrypted headers have no comments of files")
	case e.Dir && w.volumes != nil && w.opts.Format == RAR13:
		return fault(ErrOption, "volumes of this format have no directories")
	case len(w.entries) > 0 && w.volumes != nil && w.opts.Format == RAR13:
		return fault(ErrOption, "volumes of this format hold one file")
	}
	var ok bool
	if e.mtime, e.ext, ok = extTimes15(e.Modified, e.Created, e.Accessed); !ok {
		return fault(ErrOption, "a time of a file is not from 1980 to 2107")
	}
	if w.opts.Format < RAR29 || e.Comment != "" {
		// rar reads no times next to a comment.
		e.ext = nil
	}
	if w.opts.Format > RAR13 {
		if e.name, e.unicode = encodeName15(e.name); len(e.name) > most {
			return fault(ErrOption, "the name of a file is too long")
		}
	}
	if e.Link == LinkNone {
		return nil
	}
	switch {
	case e.Link != LinkSymlink || w.opts.Format < RAR20:
		return fault(ErrOption, "the format does not have this kind of link")
	case w.volumes != nil:
		return fault(ErrOption, "volumes of this format have no links")
	case e.Linkname == "" || strings.ContainsRune(e.Linkname, 0):
		return fault(ErrOption, "the target of a link is empty or has a zero byte")
	case e.HostOS != HostUnknown && !e.unix():
		return fault(ErrOption, "a symbolic link of Unix has attributes of Windows")
	}
	// The target is the data of the entry.
	e.Dir = false
	e.size = int64(len(e.Linkname))
	e.crc32 = crc32.ChecksumIEEE([]byte(e.Linkname))
	_, w.err = io.WriteString(w.input, e.Linkname)
	return w.err
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// dosTimeOf converts a time to the form of MS-DOS, which counts two seconds and
// has the time zone of the system. The zero time gives 0.
func dosTimeOf(t time.Time) (uint32, bool) {
	if t.IsZero() {
		return 0, true
	}
	t = t.In(time.Local)
	year, month, day := t.Date()
	if year < 1980 || year > 2107 {
		return 0, false
	}
	hour, minute, second := t.Clock()
	return uint32(year-1980)<<25 | uint32(month)<<21 | uint32(day)<<16 |
		uint32(hour)<<11 | uint32(minute)<<5 | uint32(second/2), true
}

// attributes15 gives the system and the attributes that the header holds. rars
// writes no attributes of Unix before RAR 2.0, for the programs of that time.
func (e *entry) attributes15(f Format) (host byte, attr uint32) {
	unix := e.unix()
	if (unix || e.Link == LinkSymlink) && f >= RAR20 {
		_, mode := e.attributes50()
		return host15Unix, uint32(mode)
	}
	a := uint32(e.Attributes)
	if unix || e.HostOS == HostUnknown && a == 0 {
		a = attrArchive
		if e.Dir {
			a = 0
		}
	}
	a &^= attrDir
	if e.Dir {
		a |= attrDir
	}
	return host15DOS, a
}

// record15 holds the fields of a file header, or of the header of a service.
type record15 struct {
	kind             byte
	name             string
	format           Format
	packed, unpacked int64
	crc              uint32
	mtime            uint32
	host             byte
	attr             uint32
	method           byte
	flags            uint16
	salt             *[8]byte
	extra            []byte // The comment, or the fields of a service.
	large            bool   // The sizes take 64 bits even if they fit in 32.
	kept             bool   // The header is that of a copy, with its version.
	version          byte
	fit              bool // The header ends in the bytes of fitSum15.
}

var errLarge15 = fault(ErrOption, "a file is too large for the format")

// image gives the header.
func (r *record15) image() ([]byte, error) {
	if r.kind == head15Sub {
		return r.extra, nil
	}
	// A header that goes out before its data must keep its size, so rars looks
	// at the unpacked size as well.
	large := r.large || r.packed > math.MaxUint32 || r.unpacked > math.MaxUint32
	switch r.format {
	case RAR20:
		sealed := r.flags&file15Password != 0 && paddedSize(r.unpacked) > math.MaxUint32
		large = large || r.unpacked >= math.MaxUint32 || sealed
	case RAR29:
		large = large || r.unpacked > 1<<31
	}
	version := byte(29)
	switch {
	case r.format == RAR15 && large:
		return nil, errLarge15
	case r.format == RAR15:
		version = 15
	case r.format == RAR20 && max(r.packed, r.unpacked) > math.MaxInt32:
		version = 26
	case r.format == RAR20:
		version = 20
	}
	if r.kept {
		version = r.version
		large = r.large || r.packed > math.MaxUint32 || r.unpacked > math.MaxUint32
	}
	flags := r.flags | long15
	size := file15Size + len(r.name) + len(r.extra)
	if large {
		flags |= file15Large
		size += 8
	}
	if r.salt != nil {
		flags |= file15Salt
		size += len(r.salt)
	}
	if r.fit {
		size += fit15Size
	}
	if size > math.MaxUint16 {
		return nil, fault(ErrOption, "a name and its comment are too long for a header")
	}
	b := head15(size, r.kind, flags, size)
	b = binary.LittleEndian.AppendUint32(b, uint32(r.packed))
	b = binary.LittleEndian.AppendUint32(b, uint32(r.unpacked))
	b = append(b, r.host)
	b = binary.LittleEndian.AppendUint32(b, r.crc)
	b = binary.LittleEndian.AppendUint32(b, r.mtime)
	b = append(b, version, r.method)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(r.name)))
	b = binary.LittleEndian.AppendUint32(b, r.attr)
	if large {
		b = binary.LittleEndian.AppendUint32(b, uint32(r.packed>>32))
		b = binary.LittleEndian.AppendUint32(b, uint32(r.unpacked>>32))
	}
	b = append(b, r.name...)
	if r.kind == head15NewSub && r.salt != nil {
		// In a service, the salt comes last.
		b = append(append(b, r.extra...), r.salt[:]...)
		sum15(b, len(b))
		return b, nil
	}
	if r.salt != nil {
		b = append(b, r.salt[:]...)
	}
	end := len(b) + len(r.extra)
	if r.kind == head15File && flags&file15Comment != 0 {
		end = len(b) // The checksum does not cover the comment.
	}
	b = append(b, r.extra...)
	if r.fit {
		b = append(b, make([]byte, fit15Size)...)
		fitSum15(b, end)
	}
	sum15(b, end)
	return b, nil
}

// fitSum15 sets the last bytes of a header so that the checksum of its first end
// bytes is that of the whole header too. The checksum of a file header leaves
// out the comment, but rar 7.30 also counts an error if that of the whole header
// does not match, even in an archive of RAR 2.02. A reader passes over bytes that
// it does not know at the end of a header.
func fitSum15(b []byte, end int) {
	table := crc32.IEEETable
	at := len(b) - fit15Size
	want, before := uint16(crc32.ChecksumIEEE(b[2:end])), crc32.ChecksumIEEE(b[2:at])
	for first := range 256 { // One of 0 and 2 always works.
		state := crc32.Update(before, table, []byte{byte(first)})
		var last [256]uint16
		for i := range last {
			last[i] = uint16(crc32.Update(state, table, []byte{0, byte(i)}))
		}
		for i := range last {
			// The bytes change the checksum apart from each other.
			need := uint16(crc32.Update(state, table, []byte{byte(i), 0})) ^ last[0] ^ want
			if j := slices.Index(last[:], need); j >= 0 {
				b[at], b[at+1], b[at+2] = byte(first), byte(i), byte(j)
				return
			}
		}
	}
}

// head15 starts a header. The checksum comes last, with sum15.
func head15(room int, kind byte, flags uint16, size int) []byte {
	b := append(make([]byte, 0, room), 0, 0, kind)
	b = binary.LittleEndian.AppendUint16(b, flags)
	return binary.LittleEndian.AppendUint16(b, uint16(size))
}

// sum15 sets the checksum of a header, over its first end bytes.
func sum15(b []byte, end int) {
	binary.LittleEndian.PutUint16(b, uint16(crc32.ChecksumIEEE(b[2:end])))
}

// mainHeader15 gives the main header.
func mainHeader15(flags uint16) []byte {
	b := head15(main15Size, head15Main, flags, main15Size)
	b = append(b, 0, 0, 0, 0, 0, 0)
	sum15(b, len(b))
	return b
}

// commentBlock15 gives the block of a comment of RAR 1.5 and 2.0, or of a file.
func commentBlock15(text string) []byte {
	size := comment15Size + len(text)
	b := head15(size, head15Comment, 0, size)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(text)))
	b = append(b, 15, 0x30)
	b = binary.LittleEndian.AppendUint16(b, uint16(crc32.ChecksumIEEE([]byte(text))))
	sum15(b, comment15Size)
	return append(b, text...)
}

// endHeader15 gives the end header of an archive in one piece.
func endHeader15() []byte {
	b := head15(7, head15End, skip15, 7)
	sum15(b, len(b))
	return b
}

// volumeEnd15 gives the end header of a volume. The checksum covers everything
// before it.
func volumeEnd15(number int, more bool, sum uint32) []byte {
	const size = 20
	flags := uint16(skip15 | end15DataCRC | end15RevSize | end15VolNumber)
	if more {
		flags |= end15NextVolume
	}
	b := head15(size, head15End, flags, size)
	b = binary.LittleEndian.AppendUint32(b, sum)
	b = binary.LittleEndian.AppendUint16(b, uint16(number)) // It wraps around.
	b = append(b, make([]byte, 7)...)
	sum15(b, len(b))
	return b
}

// crypter15 encrypts an archive of RAR 1.5 to 4.x.
type crypter15 struct {
	password string
	version  byte
	cache    crypto.KeyCache

	header     *crypto.RAR30 // nil unless the headers are encrypted.
	headerSalt [8]byte
	salt       *[8]byte // One salt for every file, from RAR 2.9 on.
}

func newCrypter15(o *WriterOptions, random func(b []byte)) (*crypter15, error) {
	c := &crypter15{password: o.Password}
	switch o.Format {
	case RAR15:
		c.version = 15
	case RAR20:
		c.version = 20
	default:
		c.version = 29
	}
	if c.password == "" {
		return c, nil
	}
	if o.EncryptHeaders {
		random(c.headerSalt[:])
		var err error
		if c.header, err = c.cache.RAR30([]byte(c.password), &c.headerSalt); err != nil {
			return nil, err
		}
	}
	if c.version == 29 {
		c.salt = new([8]byte)
		random(c.salt[:])
	}
	return c, nil
}

// file gives the cipher of the data of a file. It is nil without a password.
func (c *crypter15) file(salt *[8]byte) (crypto.StreamCipher, error) {
	if c.password == "" {
		return nil, nil
	}
	return crypto.NewLegacy(c.version, []byte(c.password), salt, &c.cache)
}

// seal gives a header as the archive holds it.
func (c *crypter15) seal(b []byte) ([]byte, error) {
	if c.header == nil {
		return b, nil
	}
	b = append(b, make([]byte, paddedSize(int64(len(b)))-int64(len(b)))...)
	if err := c.header.Clone().Encrypt(b); err != nil {
		return nil, err
	}
	return append(c.headerSalt[:len(c.headerSalt):len(c.headerSalt)], b...), nil
}

// sealRecord gives a file header as the archive holds it.
func (c *crypter15) sealRecord(r *record15) ([]byte, error) {
	b, err := r.image()
	if err != nil {
		return nil, err
	}
	return c.seal(b)
}

// archive15 writes an archive of RAR 1.5 to 4.x.
type archive15 struct {
	*Writer
	crypt  *crypter15
	packer *packer15
	// emit takes a member. The number is -1 for a block of another archive that
	// belongs to the member before it.
	emit func(i int, m *record15, data io.ReaderAt) error
	// block takes a block of RAR 2.x that belongs to the member before it.
	block  func(head []byte, data io.ReaderAt, size int64) error
	volume func() (now, began int) // As in grouper.

	packed *spool // What the current member packed to, encrypted.
	open   bool   // The current member has data in packed.
	cipher *crypto.Writer
	judge  func(i int, packed, block, coded int64) bool
}

// write15 packs the files, and writes the archive.
func (w *Writer) write15() (err error) {
	a := &archive15{Writer: w, packed: &spool{s: w.store}}
	defer func() {
		if e := a.packed.Close(); err == nil {
			err = e
		}
	}()
	if a.crypt, err = newCrypter15(&w.opts, w.random); err != nil {
		return cryptError(err)
	}
	if a.packer, err = w.newPacker(); err != nil {
		return err
	}
	if w.volumes != nil {
		return a.writeVolumes()
	}
	return a.writeOne()
}

// packer15 packs the entries of RAR 1.3 to 4.x. Every solid group has the same
// options, but for the dictionary of one that goes on after a copy.
type packer15 struct {
	*Writer
	plan      pack.Options
	dictFlags uint16 // The dictionary of the group, for the headers.
}

// newPacker makes the packer of RAR 1.3 to 4.x.
func (w *Writer) newPacker() (*packer15, error) {
	for _, e := range w.entries {
		if e.size > math.MaxUint32 && w.opts.Format <= RAR15 {
			return nil, errLarge15
		}
	}
	// Every group has the dictionary that fits the largest one.
	o := w.opts.packOptions(w.volumes != nil)
	p, err := pack.New(o, []pack.Member{{Size: w.content()}})
	if err != nil {
		return nil, &faultError{kind: ErrOption, err: err}
	}
	o.Dict, o.Gang = p.Dict(), w.gang
	return &packer15{Writer: w, plan: o, dictFlags: p.DictFlags()}, nil
}

// pack packs every entry into out. keep writes a copy between two solid groups.
func (p *packer15) pack(out pack.Output, volume func() (now, began int), keep func(i int) error) error {
	g := &grouper{Writer: p.Writer, volume: volume, keep: keep}
	g.pack = func(members []int, after *File, next func(i int) error) error {
		k, err := p.newPacker15(p.plan, members)
		if err == nil && after != nil {
			k, err = p.goOn(k, members, after)
		}
		if err != nil {
			return err
		}
		p.dictFlags = k.DictFlags()
		return p.packGroup15(k, members, out, next)
	}
	return g.run()
}

// record gives the header of a member. The caller sets the packed size.
func (a *archive15) record(i int, r pack.Result) *record15 {
	e := a.entries[i]
	if e.copied != nil {
		return a.repacked(e, r)
	}
	m := &record15{
		kind: head15File, format: a.opts.Format, name: e.name, unpacked: e.size, crc: e.crc32,
		mtime: e.mtime, method: r.Method, flags: a.packer.dictFlags,
	}
	m.host, m.attr = e.attributes15(a.opts.Format)
	if e.Dir && a.opts.Format != RAR15 {
		m.flags = file15Directory
	}
	if r.Solid {
		m.flags |= file15Solid
	}
	if a.opts.Password != "" {
		m.flags |= file15Password
		m.salt = a.crypt.salt
	}
	if e.Comment != "" {
		m.flags |= file15Comment
		m.extra, m.fit = commentBlock15(e.Comment), true
	}
	a.recordMeta(e, m)
	return m
}

// packed15 takes the packed data of the members.
type packed15 archive15

// begin starts the data of a member.
func (a *packed15) begin(e *entry) error {
	a.packed.truncate(0)
	a.open = true
	a.cipher = nil
	if !a.sealed(e) {
		return nil
	}
	c, err := a.crypt.file(a.crypt.salt)
	if err != nil {
		return cryptError(err)
	}
	a.cipher = crypto.NewWriter(a.packed, c)
	return nil
}

// GoesOn tells whether a large member is packed on, or stored after all.
func (a *packed15) GoesOn(i int, packed, block, coded int64) bool {
	if a.judge != nil {
		return a.judge(i, packed, block, coded)
	}
	return packed+block < a.entries[i].size
}

func (a *packed15) Write(i int, b []byte) error {
	if !a.open {
		if err := a.begin(a.entries[i]); err != nil {
			return err
		}
	}
	var err error
	if a.cipher != nil {
		_, err = a.cipher.Write(b)
	} else {
		_, err = a.packed.Write(b)
	}
	return err
}

func (a *packed15) Close(i int, r pack.Result) error {
	e := a.entries[i]
	if e.raw() {
		return (*archive15)(a).emitCopy(i)
	}
	m := (*archive15)(a).record(i, r)
	if r.Store && !a.sealed(e) {
		a.open = false
		m.packed = e.size
		return (*archive15)(a).send(i, m, io.NewSectionReader(a.input, e.off, e.size))
	}
	if r.Store || !a.open {
		if err := a.begin(e); err != nil {
			return err
		}
	}
	a.open = false
	if r.Store {
		// The packed data had the same key, but nobody ever sees it.
		if err := a.input.writeTo(a.cipher, e.off, e.size); err != nil {
			return err
		}
	}
	if a.cipher != nil {
		if err := a.cipher.Close(); err != nil {
			return err
		}
	}
	m.packed = a.packed.size
	return (*archive15)(a).send(i, m, a.packed)
}

// pack packs every member, and hands each one to a.send.
func (a *archive15) pack() error {
	return a.packer.pack((*packed15)(a), a.volume, a.emitCopy)
}

// mainFlags gives the flags of the main header that volumes have too.
func (a *archive15) mainFlags() uint16 {
	flags := uint16(0)
	if a.solid {
		flags |= main15Solid
	}
	if a.opts.EncryptHeaders {
		flags |= main15Password
	}
	if a.opts.Lock {
		flags |= main15Lock
	}
	return flags
}

// lead gives the blocks between the main header and the first file: the comment
// of the archive, and the name of the program that made it.
func (a *archive15) lead() ([]byte, error) {
	var b []byte
	if a.opts.Comment != "" {
		if a.opts.Format < RAR29 {
			b = commentBlock15(a.opts.Comment)
		} else {
			var err error
			if b, err = a.commentService(); err != nil {
				return nil, err
			}
		}
	}
	p, err := a.producerBlock()
	return append(b, p...), err
}

// producerBlock gives the block that names the program that made the archive.
func (a *archive15) producerBlock() ([]byte, error) {
	b, err := a.crypt.sealRecord(&record15{
		kind: head15NewSub, name: producerName, format: a.opts.Format, method: 0x30, flags: skip15,
		packed: int64(len(producer)), unpacked: int64(len(producer)), crc: crc32.ChecksumIEEE([]byte(producer)),
	})
	return append(b, producer...), err
}

// commentService gives the comment of an archive of RAR 2.9 to 4.x. It is
// encrypted if the headers are.
func (a *archive15) commentService() ([]byte, error) {
	text := []byte(a.opts.Comment)
	data, err := pack.Comment(pack.RAR29, text)
	if err != nil {
		return nil, err
	}
	m := &record15{
		kind: head15NewSub, name: "CMT", format: RAR29, host: host15Unix, method: method15Best,
		flags: dict15128K, unpacked: int64(len(text)), crc: crc32.ChecksumIEEE(text),
	}
	if a.opts.EncryptHeaders {
		// The comment has a salt of its own.
		m.salt = new([8]byte)
		a.random(m.salt[:])
		m.flags |= file15Password
		c, err := a.crypt.file(m.salt)
		if err != nil {
			return nil, cryptError(err)
		}
		data = append(data, make([]byte, paddedSize(int64(len(data)))-int64(len(data)))...)
		if err := c.Encrypt(data); err != nil {
			return nil, err
		}
	}
	m.packed = int64(len(data))
	b, err := a.crypt.sealRecord(m)
	return append(b, data...), err
}

// writeOne writes an archive in one piece.
func (a *archive15) writeOne() (err error) {
	out := &body50{w: a.out}
	if a.opts.Recovery > 0 {
		// The recovery record reads the archive again.
		out.spool = &spool{s: a.store}
		out.w = out.spool
		defer func() {
			if e := out.spool.Close(); err == nil {
				err = e
			}
		}()
	}
	flags := a.mainFlags()
	if a.opts.Comment != "" && a.opts.Format < RAR29 {
		flags |= main15Comment
	}
	if a.opts.Recovery > 0 {
		flags |= main15Protect
	}
	lead, err := a.lead()
	if err != nil {
		return err
	}
	head := append([]byte(sig15), mainHeader15(flags)...)
	if _, err := out.Write(append(head, lead...)); err != nil {
		return err
	}
	a.emit = func(_ int, m *record15, data io.ReaderAt) error {
		b, err := a.crypt.sealRecord(m)
		if err != nil {
			return err
		}
		if _, err := out.Write(b); err != nil {
			return err
		}
		_, err = io.Copy(out, io.NewSectionReader(data, 0, m.packed))
		return err //nolint:wrapcheck // the error of the reader, as it is
	}
	a.block = func(head []byte, data io.ReaderAt, size int64) error {
		if _, err := out.Write(head); err != nil {
			return err
		}
		_, err := io.Copy(out, io.NewSectionReader(data, 0, size))
		return err //nolint:wrapcheck // the error of the reader, as it is
	}
	if err := a.pack(); err != nil {
		return err
	}
	if out.spool != nil {
		if err := a.writeRecovery(out); err != nil {
			return err
		}
		if err := out.spool.writeTo(a.out, 0, out.size); err != nil {
			return err
		}
	}
	if a.opts.Format < RAR29 && !a.opts.EncryptHeaders {
		return nil
	}
	end, err := a.crypt.seal(endHeader15())
	if err != nil {
		return err
	}
	_, err = a.out.Write(end)
	return err //nolint:wrapcheck // the error of the reader or the output, as it is
}

// writeRecovery adds the recovery record. It protects everything before
// itself, and so the program before the archive too, as rar 7.30 reads it.
func (a *archive15) writeRecovery(out *body50) error {
	at := out.size
	size := at + int64(len(a.opts.SFX))
	parity := recovery.ParitySectors(size, a.opts.Recovery)
	data := recovery.RecordSize3(size, parity)
	header := func(sum uint32) ([]byte, error) {
		if a.opts.Format == RAR20 {
			return recovery.ProtectHeader(size, parity)
		}
		extra, err := recovery.ServiceExtra(size, parity)
		if err != nil {
			return nil, err
		}
		return a.crypt.sealRecord(&record15{
			kind: head15NewSub, name: "RR", format: RAR29, host: host15Unix, method: 0x30, flags: skip15,
			packed: data, unpacked: data, crc: sum, extra: extra,
		})
	}
	// The header holds the checksum of the data, so it is written again after
	// the data. Its size stays the same.
	b, err := header(0)
	if err != nil {
		return &faultError{kind: ErrOption, err: err}
	}
	if _, err := out.Write(b); err != nil {
		return err
	}
	written, err := recovery.EncodeRecord3(out, &archiveBytes{a.opts.SFX, out.spool}, size, parity, recovery.EncodeOptions{Memory: max(a.store.free, spoolChunk)})
	if err != nil {
		return err
	}
	if b, err = header(written.ServiceCRC32); err != nil {
		return err
	}
	return out.spool.patch(b, at)
}
