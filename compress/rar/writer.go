// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/builder.rs and src/write_plan.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"crypto/rand"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"slices"
	"unicode/utf8"

	"github.com/xo/magic/compress/rar/internal/blake2sp"
	"github.com/xo/magic/compress/rar/internal/gang"
	"github.com/xo/magic/compress/rar/internal/pack"
	"github.com/xo/magic/compress/rar/internal/pack50"
)

// ErrOption reports an option of a Writer, or a file for it, that the format
// cannot hold.
var ErrOption = errors.New("rar: invalid option")

// errWriterClosed reports a call after Close, or a write to a file after the
// next one was created.
var errWriterClosed = errors.New("rar: writing to a closed writer")

// Writer writes an archive. It keeps the files until Close, which packs them
// and writes everything, because a RAR archive holds the sizes before the data.
type Writer struct {
	opts    WriterOptions
	out     io.Writer
	volumes func(volume int) (io.WriteCloser, error)

	store   *storage
	gang    *gang.Gang // nil if the Writer has only the goroutine of its caller.
	input   *spool     // The data of every entry, one after the other.
	entries []*entry
	last    *entryWriter
	sizes   map[string]int64 // The files so far, for the links to them.
	closed  bool
	solid   bool           // The main header says that the archive is solid.
	random  func(b []byte) // It fills b with random bytes. A test replaces it.
	err     error          // The first error of storing a file.
}

// entry is a file of a Writer.
type entry struct {
	FileHeader
	name  string // The name as the archive holds it.
	off   int64  // Where the data starts in Writer.input.
	size  int64
	crc32 uint32
	hash  *blake2sp.Hash // nil without WriterOptions.BLAKE2sp.
	sum13 sum13          // The checksum of RAR 1.3, only for that format.
	mtime uint32         // The time for RAR 1.3 to 4.x.
	ext   []byte         // The rest of the times for RAR 2.9 to 4.x.

	unicode  bool     // The name has the flag of Unicode, in RAR 1.5 to 4.x.
	services []*entry // The access control list and the streams of a file.
	service  bool     // The entry is a service. name is its kind.
	subdata  []byte   // The fields of a service.

	copied *copied // nil for a file that is not from another archive.
}

// NewWriter makes a Writer of an archive in one piece. The options can be nil.
func NewWriter(w io.Writer, opts *WriterOptions) (*Writer, error) {
	z, err := newWriter(opts, false)
	if err != nil {
		return nil, err
	}
	z.out = w
	return z, nil
}

// NewVolumeWriter makes a Writer of an archive in volumes of at most
// WriterOptions.VolumeSize bytes, or of the sizes in WriterOptions.VolumeSizes.
// The function create opens each volume. The first one is 0. The Writer closes a
// volume before it opens the next one.
func NewVolumeWriter(create func(volume int) (io.WriteCloser, error), opts *WriterOptions) (*Writer, error) {
	z, err := newWriter(opts, true)
	if err != nil {
		return nil, err
	}
	z.volumes = create
	return z, nil
}

func newWriter(opts *WriterOptions, volumes bool) (*Writer, error) {
	z := &Writer{sizes: make(map[string]int64), random: func(b []byte) { _, _ = rand.Read(b) }} // It never fails.
	if opts != nil {
		z.opts = *opts
	}
	if z.opts.Format == 0 {
		z.opts.Format = RAR50
	}
	if z.opts.Level == 0 && z.opts.Format >= RAR50 {
		z.opts.Level = pack50.DefaultLevel
	}
	z.opts.VolumeSizes, z.opts.SFX = slices.Clone(z.opts.VolumeSizes), slices.Clone(z.opts.SFX)
	if err := z.opts.check(volumes); err != nil {
		return nil, err
	}
	z.store = newStorage(&z.opts)
	z.gang = gang.New(z.opts.Goroutines)
	z.input = &spool{s: z.store}
	return z, nil
}

// check refuses options that the format cannot hold.
func (o *WriterOptions) check(volumes bool) error {
	modern := o.Format >= RAR50
	most := maxRecovery
	if !modern {
		most = 100
	}
	switch {
	case o.Format > RAR70:
		return fault(ErrOption, "an unknown format")
	case o.Level < 0 || o.Level > 5:
		return fault(ErrOption, "the level is not 1 to 5")
	case o.Solid && o.Store:
		return fault(ErrOption, "a solid archive must be packed")
	case o.EncryptHeaders && o.Password == "":
		return fault(ErrOption, "encrypted headers need a password")
	case o.EncryptHeaders && o.Format < RAR29:
		return fault(ErrOption, "the format has no encrypted headers")
	case o.Recovery < 0 || o.Recovery > most:
		return fault(ErrOption, "the recovery percentage is out of range")
	case o.Recovery > 0 && o.Format < RAR20:
		return fault(ErrOption, "the format has no recovery record")
	case !modern && (o.Name != "" || !o.Created.IsZero()):
		return fault(ErrOption, "the format has no archive name")
	case !o.Created.IsZero() && !filetimeFits(o.Created):
		return fault(ErrOption, "the creation time is out of range")
	case !utf8.ValidString(o.Name):
		return fault(ErrOption, "the archive name is not UTF-8")
	case !modern && o.BLAKE2sp:
		return fault(ErrOption, "the format has no BLAKE2sp hash")
	case !modern && o.QuickOpen:
		return fault(ErrOption, "the format has no quick-open record")
	case o.NoCRC32 && !o.BLAKE2sp:
		return fault(ErrOption, "the files would have no checksum")
	case o.QuickOpenAbove < 0 || o.QuickOpenAbove > 0 && !o.QuickOpen:
		return fault(ErrOption, "a limit for the quick-open record needs that record")
	case len(o.SFX) != 0 && o.Format == RAR13:
		// rar 7.30 does not find such an archive after a program.
		return fault(ErrOption, "the format has no archive that extracts itself")
	case o.SolidByVolume && o.Format < RAR20:
		return fault(ErrOption, "the format has only one solid stream")
	case o.PartNames && (o.Format < RAR29 || !volumes):
		return fault(ErrOption, "a choice of the names of files needs volumes of RAR 2.9")
	case o.VolumeName != nil && (!modern || !volumes):
		return fault(ErrOption, "the names of volumes need volumes of RAR 5")
	case o.Dictionary < 0:
		return fault(ErrOption, "the size of the dictionary is negative")
	case o.Goroutines < 0:
		return fault(ErrOption, "the number of goroutines is negative")
	}
	if err := errors.Join(o.checkCoding(), o.checkSFX()); err != nil {
		return err
	}
	if modern && o.Dictionary != 0 {
		if err := pack50.CheckDict(o.Format == RAR70, o.Dictionary); err != nil {
			return &faultError{kind: ErrOption, err: err}
		}
	}
	if !modern {
		if _, err := pack.New(o.packOptions(volumes), nil); err != nil {
			return &faultError{kind: ErrOption, err: err}
		}
		if len(o.Comment) > maxComment15 {
			return fault(ErrOption, "the comment is too long for the format")
		}
	}
	if !volumes {
		if o.VolumeSize != 0 || len(o.VolumeSizes) != 0 {
			return fault(ErrOption, "volumes need NewVolumeWriter")
		}
		return nil
	}
	if err := o.checkVolumeSizes(); err != nil {
		return err
	}
	switch {
	case o.Name != "":
		return fault(ErrOption, "each volume has a name of its own")
	case o.Comment != "" && o.Format < RAR29:
		return fault(ErrOption, "volumes of this format have no comment")
	case o.Recovery > 0 && !modern:
		return fault(ErrOption, "volumes of this format have no recovery record")
	case o.Password != "" && o.Format == RAR13:
		return fault(ErrOption, "volumes of this format have no password")
	}
	return nil
}

const (
	// maxVolume keeps the sums of a volume far from an overflow.
	maxVolume = 1 << 60
	// maxRecovery is the largest recovery record of RAR 5, in percent. rars
	// stops at 100, and the rar of RARLAB takes this many (D75).
	maxRecovery = 1000
)

// Create adds a file, and gives a writer for its data. The data ends at the
// next call of Create, CreateHeader or Close. A name that ends with a slash is
// a directory.
func (w *Writer) Create(name string) (io.Writer, error) {
	return w.CreateHeader(&FileHeader{Name: name})
}

// CreateHeader adds an entry with the name, the times, the attributes, the
// owner, the access control list, the link, the comment and the version of a
// header, and gives a writer for its data. The Writer makes all other fields.
// The data ends at the next call of Create, CreateHeader, CreateStream or
// Close.
//
// If HostOS is HostUnknown, the entry gets the attributes of a plain file of
// Windows. A directory and a link have no data. A link of the kind LinkHard or
// LinkCopy must name an earlier file.
func (w *Writer) CreateHeader(h *FileHeader) (io.Writer, error) {
	if w.closed {
		return nil, errWriterClosed
	}
	if w.last != nil {
		w.last.done = true
	}
	e := &entry{FileHeader: *h}
	if err := errors.Join(w.prepareOwner(e), w.addACL(e)); err != nil {
		return nil, err
	}
	e.off = w.input.size
	if err := w.prepare(e); err != nil {
		return nil, err
	}
	w.entries = append(w.entries, e)
	if w.opts.BLAKE2sp {
		e.hash = blake2sp.New()
	}
	w.last = &entryWriter{w: w, e: e, done: e.Dir || e.Link != LinkNone}
	if e.Link == LinkNone && !e.Dir {
		w.sizes[e.Name] = 0
	}
	return w.last, nil
}

// prepare checks the header of an entry, and completes it.
func (w *Writer) prepare(e *entry) error {
	if err := checkName(e); err != nil {
		return err
	}
	if e.Comment != "" && w.volumes != nil {
		return fault(ErrOption, "a file in volumes has no comment")
	}
	if e.SolidStart && w.opts.Solid && w.opts.Format < RAR20 {
		return fault(ErrOption, "the format has only one solid stream")
	}
	// Only a file with data of its own can differ from the rest here.
	e.Store = e.Store && !w.opts.Store && !e.Dir && e.Link == LinkNone
	if e.Store && w.opts.Solid && w.opts.Format < RAR20 {
		// rar cannot unpack a file after a stored one that comes first.
		return fault(ErrOption, "a solid archive of the format has no stored files")
	}
	e.name = e.Name
	w.prepareVersion(e)
	if w.opts.Format < RAR50 {
		return w.prepare15(e)
	}
	e.name = encodeName50(e.name)
	return w.prepare50(e)
}

// unix tells whether the attributes are the mode of a file of Unix.
func (e *entry) unix() bool {
	return e.HostOS == HostUnix || e.HostOS == HostMacOS || e.HostOS == HostBeOS
}

// entryWriter takes the data of one entry.
type entryWriter struct {
	w    *Writer
	e    *entry
	done bool
}

func (f *entryWriter) Write(p []byte) (int, error) {
	switch {
	case f.w.err != nil:
		return 0, f.w.err
	case f.done && len(p) == 0:
		return 0, nil
	case f.done && (f.e.Dir || f.e.Link != LinkNone):
		return 0, fault(ErrOption, "a directory or a link has no data")
	case f.done:
		return 0, errWriterClosed
	}
	n, err := f.w.input.Write(p)
	f.e.size += int64(n)
	f.e.crc32 = crc32.Update(f.e.crc32, crc32.IEEETable, p[:n])
	if f.e.hash != nil {
		_, _ = f.e.hash.Write(p[:n]) // A hash never fails.
	}
	if f.w.opts.Format == RAR13 {
		_, _ = f.e.sum13.Write(p[:n]) // It never fails.
	}
	if !f.e.service {
		f.w.sizes[f.e.Name] = f.e.size
	}
	f.w.err = err
	return n, err
}

// Close packs the files, and writes the archive. It closes every temporary
// file, also when it fails. It does not close the writer below. A Writer that
// is not wanted any more needs Close too, or its temporary files stay.
func (w *Writer) Close() error {
	if w.closed {
		return errWriterClosed
	}
	w.closed = true
	if w.last != nil {
		w.last.done = true
	}
	err := w.err
	if err == nil {
		err = w.settle()
	}
	if err == nil {
		err = w.addSFX()
	}
	if err == nil {
		switch {
		case w.opts.Format >= RAR50:
			err = w.write50()
		case w.opts.Format == RAR13:
			err = w.write13()
		default:
			err = w.write15()
		}
	}
	return errors.Join(err, w.input.Close())
}

// FileInfoHeader makes a header of a file of Unix from fi, with the name, the
// mode and the time. The name is only the base name: change FileHeader.Name to
// put the file in a directory. The link is the target of a symbolic link. The
// owner is not part of fs.FileInfo in a portable way. Set FileHeader.Owner to
// keep it.
func FileInfoHeader(fi fs.FileInfo, link string) (*FileHeader, error) {
	h := &FileHeader{Name: fi.Name(), HostOS: HostUnix, Modified: fi.ModTime()}
	mode := fi.Mode()
	h.Attributes = uint64(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		h.Attributes |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		h.Attributes |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		h.Attributes |= 0o1000
	}
	switch mode.Type() {
	case 0:
		h.Attributes |= 0o100000
		h.UnpackedSize = fi.Size()
	case fs.ModeDir:
		h.Attributes |= 0o040000
		h.Dir = true
	case fs.ModeSymlink:
		h.Attributes |= 0o120000
		h.Link, h.Linkname = LinkSymlink, link
	default:
		return nil, fault(ErrOption, "RAR has only files, directories and links")
	}
	return h, nil
}
