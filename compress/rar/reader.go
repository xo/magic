// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/lib.rs, src/volume_members.rs and
// src/volume_extract.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"
	"time"

	"github.com/xo/magic/compress/rar/internal/unpack"
)

// sfxScan is how far into a file an archive can start. The program that
// extracts the archive is before it.
const sfxScan = 8 << 20

// The signatures of the versions before RAR 5.
const (
	sig13 = "RE~^"
	sig15 = "Rar!\x1a\x07\x00"
)

// Reader reads an archive. Its methods, and the methods of its files, are safe
// for concurrent use.
type Reader struct {
	Format Format
	Files  []*File

	Solid bool
	// Locked tells that rar must not change the archive.
	Locked bool
	// Encrypted tells that the headers are encrypted too.
	Encrypted bool
	// Volume tells that the archive is one of several volumes.
	Volume bool
	// More tells that a volume follows the last one that the reader got.
	More bool
	// Truncated tells that the archive ends before its end header. Every file
	// in Files is whole.
	Truncated bool
	// SFXSize is the size of the program before the first volume, or 0.
	SFXSize int64
	// RecoveryOffset is where the recovery record of the first volume starts,
	// or 0. The archive can end inside that record.
	RecoveryOffset int64
	// Name is the original name of the archive, and Created is when it was
	// made. Only RAR 5 holds them, and only if the program was asked to, as
	// with rar -am.
	Name    string
	Created time.Time
	// VolumeNumber is the number of the first volume that the reader got. The
	// first one of a set is 0. It is -1 for a volume that does not hold it, as
	// before RAR 2.9.
	VolumeNumber int

	opts  ReaderOptions
	cache keyCache
	// comment reads the comment of the archive, or is nil.
	comment func() ([]byte, error)

	mu   sync.Mutex
	idle *session // The decoder that no open file uses, or nil.

	origin origin
	// previous holds, for each file, the coded file before it. chain makes it.
	chain    sync.Once
	previous []*File
}

// File is a file of an archive.
type File struct {
	FileHeader
	// Streams holds the alternate data streams of a file of NTFS.
	Streams []*Stream

	r     *Reader
	index int
	parts []part
	err   error // Why the file cannot be opened, or nil.
	coder coder
	// comment reads the comment of a file of RAR 5, or is nil.
	comment func() ([]byte, error)
	acl     *File // The access control list, or nil.
	// trail holds the blocks after the file that belong to it.
	trail []*trailer
}

// part is the packed data of a file in one volume.
type part struct {
	r         io.ReaderAt
	off, size int64
}

// coder decodes a file in one version of the format.
type coder interface {
	// coded tells whether the file goes through the decoder of the session.
	coded() bool
	// chained tells whether the file needs the files before it.
	chained() bool
	// open starts the file. s is nil when the file is not coded.
	open(f *File, s *session) (*stream, error)
}

// NewReader reads the headers of an archive of size bytes. The archive can
// start after a program that extracts it.
func NewReader(r io.ReaderAt, size int64, opts *ReaderOptions) (*Reader, error) {
	return NewVolumeReader([]Volume{{R: r, Size: size}}, opts)
}

// NewVolumeReader reads the headers of an archive in several volumes, which
// must be in their order. A file whose parts are not all there has an entry,
// but Open gives ErrVolume.
func NewVolumeReader(volumes []Volume, opts *ReaderOptions) (*Reader, error) {
	if len(volumes) == 0 {
		return nil, fault(ErrVolume, "there are no volumes")
	}
	r := new(Reader)
	if opts != nil {
		r.opts = *opts
	}
	var set volumeSet
	for i, v := range volumes {
		if err := r.addVolume(&set, i, v); err != nil {
			if len(volumes) > 1 {
				err = fmt.Errorf("%w (in volume %d)", err, i+1)
			}
			return nil, err
		}
	}
	set.finish()
	r.Files = set.files
	for i, f := range r.Files {
		f.r, f.index = r, i
	}
	return r, nil
}

// volumeSet joins the parts of the files of the volumes.
type volumeSet struct {
	files []*File
	// open is the file that goes on in the next volume, or nil.
	open *File
	// last is the file that the blocks after it belong to, or nil.
	last     *File
	numbered bool
	number   uint64 // The number of the volume before.
	services *volumeSet
}

// add adds the part of a file in one volume.
func (s *volumeSet) add(f *File, before, after bool, join func(first *File) error) {
	if before && s.open != nil {
		first := s.open
		if err := join(first); err != nil {
			first.err = err
		}
		first.parts = append(first.parts, f.parts...)
		first.PackedSize += f.PackedSize
		s.last = first
		if !after {
			s.open = nil
		}
		return
	}
	s.finish()
	if before {
		f.err = fault(ErrVolume, "the file starts in an earlier volume")
	}
	s.files = append(s.files, f)
	s.last = f
	if after {
		s.open = f
	}
}

// finish ends the set. A file that goes on has no more parts.
func (s *volumeSet) finish() {
	if s.open != nil && s.open.err == nil {
		s.open.err = fault(ErrVolume, "the file goes on in a volume that is missing")
	}
	s.open = nil
	if s.services != nil {
		s.services.finish()
	}
}

// addVolume reads the headers of a volume.
func (r *Reader) addVolume(set *volumeSet, i int, v Volume) error {
	format, off, err := findArchive(v.R, v.Size)
	if err != nil {
		return err
	}
	if i == 0 {
		r.Format, r.SFXSize = format, off
	} else if family(format) != family(r.Format) {
		return fault(ErrVolume, "the volumes have different formats")
	}
	switch format {
	case RAR50:
		return r.addVolume50(set, i, v, off)
	case RAR13:
		return r.addVolume13(set, i, v, off)
	default:
		return r.addVolume15(set, i, v, off)
	}
}

// family gives the first format with the same headers as f.
func family(f Format) Format {
	switch f {
	case RAR20, RAR29:
		return RAR15
	case RAR70:
		return RAR50
	}
	return f
}

// findArchive looks for the signature of an archive. A signature of RAR 1.5 or
// later wins over an earlier one of RAR 1.3, which can be chance.
func findArchive(r io.ReaderAt, size int64) (Format, int64, error) {
	const overlap = len(sig50) - 1
	buf := make([]byte, 64<<10+overlap)
	old := int64(-1)
	kept := 0
	for off := int64(0); off < size && off <= sfxScan; {
		n := int(min(size-off, int64(len(buf)-kept)))
		if m, err := r.ReadAt(buf[kept:kept+n], off); m < n {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, 0, err
		}
		b := buf[:kept+n]
		base := off - int64(kept)
		at15, at50 := bytes.Index(b, []byte(sig15)), bytes.Index(b, []byte(sig50))
		at, format := at50, RAR50
		if at < 0 || at15 >= 0 && at15 < at {
			at, format = at15, RAR15
		}
		if at >= 0 && base+int64(at) <= sfxScan {
			return format, base + int64(at), nil
		}
		if old < 0 {
			if at := bytes.Index(b, []byte(sig13)); at >= 0 {
				old = base + int64(at)
			}
		}
		off += int64(n)
		kept = copy(buf, b[max(len(b)-overlap, 0):])
	}
	if old >= 0 && old <= sfxScan {
		return RAR13, old, nil
	}
	return 0, 0, fault(ErrFormat, "the signature is missing")
}

// ReadComment gives the comment of the archive, or an empty string.
func (r *Reader) ReadComment() (string, error) {
	if r.comment == nil {
		return "", nil
	}
	b, err := r.comment()
	return string(b), err
}

// ReadComment gives the comment of the file, or an empty string.
func (f *File) ReadComment() (string, error) {
	if f.comment != nil {
		b, err := f.comment()
		return string(b), err
	}
	switch c := f.coder.(type) {
	case *coder13:
		if c.first.flags&file13Comment != 0 {
			return comment13(c.first.extra)
		}
	case *coder15:
		if b := c.first.comment; b != nil {
			comment, err := parseComment(b)
			if err != nil {
				return "", err
			}
			text, err := comment.read()
			return string(text), err
		}
	}
	return "", nil
}

// Open opens the file for reading. The reader gives the data, and an error in
// place of io.EOF when the data does not match its checksum. Use the data only
// after io.EOF.
//
// To open a file of a solid archive, the reader decodes the files before it
// that it did not decode yet.
func (f *File) Open() (io.ReadCloser, error) {
	if f.err != nil {
		return nil, f.err
	}
	if !f.coder.coded() {
		st, err := f.coder.open(f, nil)
		if err != nil {
			return nil, err
		}
		return &fileReader{st: st}, nil
	}
	s, err := f.r.session(f)
	if err != nil {
		return nil, err
	}
	st, err := s.start(f)
	if err != nil {
		f.r.release(s)
		return nil, err
	}
	return &fileReader{r: f.r, s: s, st: st}, nil
}

// fileReader is an open file.
type fileReader struct {
	mu     sync.Mutex
	r      *Reader
	s      *session // The decoder, until the file ends.
	st     *stream
	closed bool
}

func (f *fileReader) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, fs.ErrClosed
	}
	n, err := f.st.Read(p)
	if err != nil {
		f.free()
	}
	return n, err
}

// Close closes the file. The data that was not read is not checked.
func (f *fileReader) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return fs.ErrClosed
	}
	f.closed = true
	f.free()
	return nil
}

func (f *fileReader) free() {
	if f.s != nil {
		f.r.release(f.s)
		f.s = nil
	}
}

// session is the state that the files of a solid archive share. One open file
// uses it at a time.
type session struct {
	// next is the index of the file that the state is ready for, when cur
	// ended.
	next int
	cur  *stream // The last file that was started, or nil.
	// vm limits the work of the filter programs, or is nil before the first.
	vm *unpack.VMBudget

	decoders
}

// session gives a decoder that is ready for f.
func (r *Reader) session(f *File) (*session, error) {
	r.mu.Lock()
	s := r.idle
	r.idle = nil
	r.mu.Unlock()
	if s == nil {
		s = new(session)
	}
	if !f.coder.chained() {
		s.cur, s.next = nil, f.index
		return s, nil
	}
	start := f.index
	for start > 0 {
		c := r.Files[start].coder
		if c.coded() && !c.chained() {
			break
		}
		start--
	}
	if s.next <= start || s.next > f.index {
		*s = session{next: start}
	}
	if err := s.drain(); err != nil {
		return nil, err
	}
	for i := s.next; i < f.index; i++ {
		g := r.Files[i]
		if g.err != nil || !g.coder.coded() {
			continue
		}
		if _, err := s.start(g); err != nil {
			if !ownError(err) {
				return nil, err
			}
			continue
		}
		if err := s.drain(); err != nil {
			return nil, err
		}
	}
	s.next = f.index
	return s, nil
}

// release gives a decoder back.
func (r *Reader) release(s *session) {
	r.mu.Lock()
	r.idle = s
	r.mu.Unlock()
}

// start starts a file, and makes s ready for the one after it.
func (s *session) start(f *File) (*stream, error) {
	s.next = f.index + 1
	s.cur = nil
	st, err := f.coder.open(f, s)
	if err != nil {
		if !f.r.Solid && !f.coder.chained() {
			s.decoders = decoders{}
		}
		return nil, err
	}
	s.cur = st
	return st, nil
}

// drain decodes the rest of the last file, for the files after it. A fault in
// it does not stop them.
func (s *session) drain() error {
	if s.cur == nil {
		return nil
	}
	_, err := io.Copy(io.Discard, s.cur)
	s.cur = nil
	if err != nil && !ownError(err) {
		return err //nolint:wrapcheck // the error of the reader, as it is
	}
	return nil
}

// ownError tells whether an error is a fault of the archive, and not of the
// reader of the caller.
func ownError(err error) bool {
	for _, kind := range []error{ErrFormat, ErrUnsupported, ErrCorrupt, ErrChecksum, ErrPassword, ErrWrongPassword, ErrVolume, ErrLink} {
		if errors.Is(err, kind) {
			return true
		}
	}
	return false
}

// stream is the data of a file as it decodes.
type stream struct {
	src io.Reader
	// sums gets the data.
	sums []io.Writer
	// end checks the file after src ended, or failed with an error that is not
	// io.EOF. Its error takes the place of io.EOF.
	end func(n int64, err error) error
	n   int64
	err error
}

func (s *stream) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.src.Read(p)
	for _, w := range s.sums {
		_, _ = w.Write(p[:n])
	}
	s.n += int64(n)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = nil
		}
		if s.err = s.end(s.n, err); s.err == nil {
			s.err = io.EOF
		}
		return n, s.err
	}
	return n, nil
}

// packed reads the parts of a file one after the other.
type packed struct {
	parts []part
	cur   *io.SectionReader
}

func (p *packed) Read(b []byte) (int, error) {
	for {
		if p.cur == nil {
			if len(p.parts) == 0 {
				return 0, io.EOF
			}
			next := p.parts[0]
			p.parts = p.parts[1:]
			p.cur = io.NewSectionReader(next.r, next.off, next.size)
		}
		n, err := p.cur.Read(b)
		if errors.Is(err, io.EOF) {
			p.cur = nil
			if n == 0 {
				continue
			}
			err = nil
		}
		return n, err
	}
}
