// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rewrite.rs and src/rewrite_plan.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes them: where rars refuses, it does what rar does (D76).

package rar

import (
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xo/magic/compress/rar/internal/blake2sp"
)

// Copy adds a file of another archive, without packing it again. To delete a
// file from an archive, copy all the others to a new one. Reader.WriterOptions
// gives the options for that.
//
// The Writer does not need the password of an encrypted file, and does not check
// the data. A file that is not encrypted stays so, also if the Writer has a
// password. The file keeps everything in its header, and the blocks that belong
// to it, such as its comment.
//
// The Writer reads the packed data in Close. The archive of the file must stay
// open until then, so do not write the new archive over it.
//
// The two archives must have related formats: RAR 1.3, or RAR 1.5 to 4.x, or
// RAR 5 and 7. To change the format, open the file and use CreateHeader.
//
// A file of a solid archive needs the files before it. If one of them is
// missing, or another file is between them, Close unpacks the file and packs it
// again with the options of the Writer. In RAR 1.3 and 1.5, if it packs one file
// of a solid archive, it packs all of them. If such a file is encrypted, both the
// Reader and the Writer need a password.
//
// Copy does not look at Reader.Locked, and does not change a link to a file that
// is gone.
func (w *Writer) Copy(f *File) error {
	h := f.FileHeader
	return w.CopyHeader(&h, f)
}

// CopyHeader is Copy with another name, version, owner, comment, other times and
// attributes, or another target of a link of RAR 5. To make the header, change a
// copy of File.FileHeader. What is the same as there stays as the archive holds
// it. An empty Comment keeps the comment of the file. A new Version that is not 0
// replaces the number at the end of the name. The Writer ignores a change of
// the sizes, the checksums, the method and the encryption.
func (w *Writer) CopyHeader(h *FileHeader, f *File) error {
	if w.closed {
		return errWriterClosed
	}
	if w.last != nil {
		w.last.done = true
	}
	switch {
	case f.err != nil:
		return f.err
	case family(f.r.Format) != family(w.opts.Format):
		return fault(ErrOption, "a file of another format cannot be copied without packing it again")
	case h.Dir != f.Dir || h.Link != f.Link || h.LinkDir != f.LinkDir:
		return fault(ErrOption, "a copy cannot change the kind of a file")
	case len(h.ACL) != 0:
		return fault(ErrOption, "a copy cannot change the access control list of a file")
	case h.Comment != "" && w.volumes != nil:
		return fault(ErrOption, "a file in volumes has no comment")
	}
	e := &entry{FileHeader: *h, copied: &copied{f: f}}
	e.Store, e.SolidStart = false, false
	if h.Version != f.Version && h.Version != 0 {
		if f.Version != 0 {
			e.Name = strings.TrimSuffix(e.Name, ";"+strconv.FormatUint(f.Version, 10))
		}
		w.prepareVersion(e)
	}
	if err := w.reown(e); err != nil {
		return err
	}
	if e.renamed() {
		if err := checkName(e); err != nil {
			return err
		}
	}
	e.copied.size = parted(f.parts).size()
	var err error
	switch c := f.coder.(type) {
	case *coder50:
		err = w.keep50(e, c)
	case *coder15:
		err = w.keep15(e, c)
	case *coder13:
		err = w.keep13(e, c)
	}
	if err != nil {
		return err
	}
	w.entries = append(w.entries, e)
	w.last = nil
	if !e.Dir && e.Link != LinkSymlink && e.Link != LinkWinSymlink && e.Link != LinkJunction {
		w.sizes[e.Name] = max(f.UnpackedSize, 0)
	}
	return nil
}

// copied is a file that comes from another archive.
type copied struct {
	f *File
	// again tells that the file is unpacked and packed again.
	again bool
	size  int64 // The size of the packed data.
	// owned tells that owner takes the place of the owner in the archive.
	owned bool
	owner *Owner

	// The header of the file, for one of the three families of formats.
	k50 *kept50
	k15 *record15
	k13 *file13

	// The blocks after the file.
	trail50 []cut
	trail15 []service15
}

// raw tells whether the entry keeps its packed data.
func (e *entry) raw() bool {
	return e.copied != nil && !e.copied.again
}

// sealed tells whether the Writer encrypts the data of an entry. A copy stays
// as it was.
func (w *Writer) sealed(e *entry) bool {
	return w.opts.Password != "" && (e.copied == nil || e.copied.f.Encrypted)
}

// renamed tells whether a copy gets another name.
func (e *entry) renamed() bool { return e.Name != e.copied.f.Name }

// retimed tells whether a copy gets other times.
func (e *entry) retimed() bool {
	f := e.copied.f
	return !e.Modified.Equal(f.Modified) || !e.Created.Equal(f.Created) || !e.Accessed.Equal(f.Accessed)
}

// remoded tells whether a copy gets other attributes.
func (e *entry) remoded() bool {
	return e.HostOS != e.copied.f.HostOS || e.Attributes != e.copied.f.Attributes
}

// reown checks the owner of a copy, and tells copied if it is a new one.
func (w *Writer) reown(e *entry) error {
	was, now := e.copied.f.Owner, e.Owner
	switch {
	case was == now, was != nil && now != nil && *was == *now:
		e.Owner = nil
		return nil
	}
	err := w.prepareOwner(e)
	// The header of the copy has the owner, or a block after it. A nil Owner
	// keeps packServices from writing it again.
	e.copied.owned, e.copied.owner, e.Owner = true, e.Owner, nil
	return err
}

// checkName checks the name of an entry, and tells a directory by it.
func checkName(e *entry) error {
	if strings.HasSuffix(e.Name, "/") {
		e.Name = strings.TrimRight(e.Name, "/")
		e.Dir = e.Dir || e.Link == LinkNone && e.copied == nil
	}
	if e.Name == "" || strings.HasPrefix(e.Name, "/") || strings.ContainsRune(e.Name, 0) {
		return fault(ErrOption, "the name of a file is empty or not relative")
	}
	for part := range strings.SplitSeq(strings.ReplaceAll(e.Name, `\`, "/"), "/") {
		if part == ".." {
			return fault(ErrOption, "the name of a file leaves its directory")
		}
	}
	return nil
}

// parted reads the parts of a file as one.
type parted []part

func (p parted) ReadAt(b []byte, off int64) (int, error) {
	n := 0
	for _, part := range p {
		if off >= part.size {
			off -= part.size
			continue
		}
		want := int(min(int64(len(b)-n), part.size-off))
		m, err := part.r.ReadAt(b[n:n+want], part.off+off)
		n += m
		if m < want {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}
		if n == len(b) {
			return n, nil
		}
		off = 0
	}
	return n, io.EOF
}

func (p parted) size() int64 {
	n := int64(0)
	for _, part := range p {
		n += part.size
	}
	return n
}

// packedData gives the packed data of the file, as the archive holds it.
func (f *File) packedData() io.ReaderAt {
	return parted(f.parts)
}

// trailer is a block that belongs to the file before it, such as an NTFS
// stream or a comment. One of the three kinds of header is not nil.
type trailer struct {
	first50, last50 *file50  // In RAR 5 and 7.
	first15, last15 *file15  // In RAR 3 and 4.
	sub             *block15 // A block of RAR 2.x.
	parts           []part
}

// before gives the file whose data a coded file goes on from, or nil if it
// starts from nothing.
func (f *File) before() *File {
	if !f.coder.chained() {
		return nil
	}
	f.r.chain.Do(func() {
		f.r.previous = make([]*File, len(f.r.Files))
		var last *File
		for i, g := range f.r.Files {
			f.r.previous[i] = last
			if g.coder.coded() {
				last = g
			}
		}
	})
	return f.r.previous[f.index]
}

// decoded decodes a file, and hands the decoders to use as they are after it.
func (f *File) decoded(use func(d *decoders)) error {
	s, err := f.r.session(f)
	if err != nil {
		return err
	}
	defer f.r.release(s)
	if !f.coder.chained() {
		// An empty file does not reach the decoder, which can hold another stream.
		s.decoders = decoders{}
	}
	st, err := s.start(f)
	if err != nil {
		return err
	}
	s.cur = nil
	if _, err := io.Copy(io.Discard, st); err != nil {
		return err //nolint:wrapcheck // the error of the reader, as it is
	}
	use(&s.decoders)
	return nil
}

// flagged tells whether the header of a coded file alone says that it goes on
// from the file before it. In the older formats the main header says it.
func (f *File) flagged() (chained, known bool) {
	switch c := f.coder.(type) {
	case *coder50:
		return c.chained(), true
	case *coder15:
		return c.first.solid(), c.first.version >= 20
	}
	return false, false
}

// goesOn tells whether a coded file goes on from the file before it in an
// archive that is solid or not.
func (f *File) goesOn(solid bool) bool {
	chained, known := f.flagged()
	if family(f.r.Format) == RAR50 {
		return chained
	}
	return solid && (chained || !known)
}

// codes tells whether the data of an entry can go through the decoder of a
// solid archive.
func (w *Writer) codes(e *entry) bool {
	if e.copied != nil {
		return e.copied.f.coder.coded()
	}
	return !w.opts.Store && !e.Store && !e.Dir && e.Link == LinkNone && (e.size > 0 || w.opts.Format <= RAR15)
}

// settle decides which copies keep their packed data, and unpacks the others.
func (w *Writer) settle() error {
	for w.dropBroken() {
	}
	w.solid = w.solidCopies()
	for _, e := range w.entries {
		if e.copied != nil && e.copied.again {
			if err := w.unpack(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// solidCopies tells whether the main header must say that the archive is solid.
func (w *Writer) solidCopies() bool {
	return w.opts.Solid || slices.ContainsFunc(w.entries, func(e *entry) bool {
		return e.raw() && w.codes(e) && e.copied.f.coder.chained()
	})
}

// dropBroken marks the copies that would not decode any more. It tells whether
// it found one, because the archive can stop being solid with it.
func (w *Writer) dropBroken() bool {
	solid := w.solidCopies()
	var last *entry
	dropped, packs := false, false
	for _, e := range w.entries {
		if !w.codes(e) {
			continue
		}
		if e.raw() {
			f := e.copied.f
			var from *File
			fits := true
			if last != nil && f.goesOn(solid) {
				if fits = last.raw(); fits {
					from = last.copied.f
				}
			}
			if !fits || from != f.before() {
				e.copied.again = true
				dropped = true
			}
		}
		packs = packs || !e.raw()
		last = e
	}
	if w.opts.Format > RAR15 || !solid || !packs {
		return dropped
	}
	// No file of these formats can start anew in a solid archive.
	for _, e := range w.entries {
		if e.raw() && w.codes(e) && (w.opts.Solid || e.copied.f.coder.chained()) {
			e.copied.again = true
			dropped = true
		}
	}
	return dropped
}

// unpack gets the data of a copy, so that the Writer packs it.
func (w *Writer) unpack(e *entry) error {
	f := e.copied.f
	if f.Encrypted && w.opts.Password == "" {
		return fault(ErrPassword, "an encrypted file must be packed again, and the Writer has no password")
	}
	r, err := f.Open()
	if err != nil {
		return err
	}
	e.off = w.input.size
	e.size, e.crc32, e.sum13 = 0, 0, 0
	if w.opts.BLAKE2sp {
		e.hash = blake2sp.New()
	}
	_, err = io.Copy(&entryWriter{w: w, e: e}, r)
	return errors.Join(err, r.Close())
}

// origin is what a Reader keeps of an archive for WriterOptions.
type origin struct {
	name      string
	created   time.Time
	quickOpen bool
	recovery  int
}

// WriterOptions gives the options that make an archive like this one, for its
// files that go to a new one with Writer.Copy. It has the format, the password,
// the comment, the recovery record and the other marks of the archive, and level
// 3. It leaves out the size of the volumes, and the program of a
// self-extracting archive. NewVolumeWriter does not accept all of the options.
//
// If Locked is true, the options have the lock too. The programs of RARLAB
// refuse to change such an archive. They also drop the recovery record when they
// change an archive. To do the same, set Recovery to 0.
func (r *Reader) WriterOptions() (*WriterOptions, error) {
	o := &WriterOptions{
		Format: r.Format, Level: 3, Solid: r.Solid, EncryptHeaders: r.Encrypted, Lock: r.Locked,
		Name: r.origin.name, Created: r.origin.created, QuickOpen: r.origin.quickOpen, Recovery: r.origin.recovery,
	}
	encrypted := r.Encrypted
	for _, f := range r.Files {
		encrypted = encrypted || f.Encrypted
		if c, ok := f.coder.(*coder50); ok {
			o.BLAKE2sp = o.BLAKE2sp || f.BLAKE2sp != nil
			if dict, _, err := c.first.dictionary(); err == nil && c.first.info&0x3f == 1 {
				o.Format, o.Dictionary = RAR70, max(o.Dictionary, dict)
			}
		}
	}
	if encrypted {
		o.Password = r.opts.Password
	}
	var err error
	o.Comment, err = r.ReadComment()
	return o, err
}
