// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates src/repair_fallback.rs and the repair of src/rar50.rs and
// src/rar15_40.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: it repairs an archive
// whose headers are damaged too, it finds data that moved, and it makes an
// archive again from its good headers, as the rar of RARLAB does (D76).

package rar

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"slices"

	"github.com/xo/magic/compress/rar/internal/recovery"
)

// ErrRepair reports an archive or a set of volumes that cannot be repaired.
var ErrRepair = errors.New("rar: cannot repair")

// RepairOptions holds the options of a repair, and of the functions for recovery
// volumes. The zero value and nil have the defaults.
type RepairOptions struct {
	// Password opens an archive with encrypted headers.
	Password string
	// MaxMemory is the most repaired data that is held in memory. The rest goes
	// to temporary files. 0 stands for 64 MiB, and a negative number for none.
	// The memory that the work takes is not part of it.
	MaxMemory int64
	// TempDir is the directory of the temporary files. If it is empty, they go
	// where os.CreateTemp puts them.
	TempDir string
	// TempFile makes a temporary file, in place of TempDir. Each file is closed
	// once.
	TempFile func() (TempFile, error)
}

// storage makes the storage that the options ask for.
func (o *RepairOptions) storage() *storage {
	if o == nil {
		o = new(RepairOptions)
	}
	return newStorage(&WriterOptions{MaxMemory: o.MaxMemory, TempDir: o.TempDir, TempFile: o.TempFile})
}

// RepairReport tells what Repair did.
type RepairReport struct {
	Format Format
	// Changed tells whether the output differs from the input.
	Changed bool
	// Verified tells that a recovery record confirms all data before it. If it is
	// false, a file can still be damaged. Read each file to its end to find out.
	Verified bool
	// Rebuilt tells that the output was made from the headers that are good,
	// because no recovery record repaired the others. Files can be missing.
	Rebuilt bool
	// Damaged is the number of parts of the archive that did not match the
	// recovery record, and Repaired is how many of them are good now. A part has
	// 512 bytes in RAR 2.0 to 4.x. RAR 5 has up to 200 parts.
	Damaged, Repaired int64
	// RecordLost tells that the archive had a recovery record, and the output has
	// none.
	RecordLost bool
	// RecordError tells why the recovery record did not repair the archive. It is
	// nil if it did, or if the archive has no record.
	RecordError error
}

// Repair repairs an archive of size bytes, and writes the result to w. The
// archive can start after a program that extracts it.
//
// If the archive has a recovery record, Repair makes the damaged data again. It
// also finds data that moved, because bytes went missing or came in between. A
// record that is damaged itself still works in part. If the archive has no
// record, or the damage is too much for it, Repair writes a new archive from
// each file whose header is good. The data of such a file can be damaged, and
// RepairReport.Verified is then false. As with rar, the streams and the access
// control list of a file whose header is lost then belong to the file before it.
// For RAR 1.5 to 4.x, the new archive has no comments, services or exact times.
//
// Repair returns ErrRepair if nothing can be saved, and ErrUnsupported for RAR
// 1.3. After an error of the archive, nothing was written to w. An archive with
// encrypted headers needs the password, except to repair damaged data of RAR 5
// with a recovery record. Only RAR 5 can make such an archive again from its
// headers.
func Repair(w io.Writer, r io.ReaderAt, size int64, opts *RepairOptions) (*RepairReport, error) {
	p := &repairer{input: r, r: r, size: size, scratch: scratch{store: opts.storage()}}
	if opts != nil {
		p.opts.Password = opts.Password
	}
	out, err := p.repair()
	if err == nil {
		err = p.write(w, out)
	}
	if e := p.scratch.Close(); err == nil {
		err = e
	}
	if err != nil {
		return nil, err
	}
	return &p.report, nil
}

const (
	// maxRecords is how many recovery records of one archive are tried. An
	// archive that holds others has more than one.
	maxRecords = 4
	// repairBuffer is the size of the pieces that a repair copies.
	repairBuffer = 64 << 10
)

// repairer repairs one archive.
type repairer struct {
	input io.ReaderAt
	// r is the input, with its signature if that was damaged.
	r       io.ReaderAt
	size    int64
	opts    ReaderOptions
	cache   keyCache
	scratch scratch
	report  RepairReport
	// unsure tells that neither the signature nor the main header is good.
	unsure bool
	// found is the damaged parts that are good in a partial repair.
	found int64
}

// repair gives the repaired archive.
func (p *repairer) repair() (*image, error) {
	format, start, err := findArchive(p.r, p.size)
	if err != nil && !ownError(err) {
		return nil, err
	}
	// The signature can be damaged. Then one that is found can be the one of an
	// archive inside this one.
	if err != nil || start > 0 {
		x50 := p.parser50(p.r, p.size, 0)
		x15 := p.parser15(p.r, p.size, 0)
		if b, e := x50.block(int64(len(sig50))); e == nil && (b.kind == head50Main || b.kind == head50Crypt) {
			format, start = RAR50, 0
			p.sign(sig50)
		} else if b, e := x15.block(int64(len(sig15))); e == nil && b.kind == head15Main && len(b.head) >= main15Size {
			format, start = RAR15, 0
			p.sign(sig15)
		} else if err != nil {
			// The version is not known, but a recovery record can tell.
			format, start, p.unsure = RAR50, 0, true
			places, err := p.findRecords15(0)
			if err != nil {
				return nil, err
			}
			if len(places) > 0 {
				format = RAR15
			}
		}
	}
	p.report.Format = format
	switch family(format) {
	case RAR13:
		return nil, fault(ErrUnsupported, "RAR 1.3 has nothing to repair an archive with")
	case RAR15:
		return p.repair15(start)
	}
	return p.repair50(start)
}

// sign puts a good signature in place of the damaged one.
func (p *repairer) sign(sig string) {
	m := new(image)
	m.addBytes([]byte(sig))
	m.add(p.input, int64(len(sig)), p.size-int64(len(sig)))
	p.r = m
}

// write copies the output to w, and tells whether it differs from the input.
func (p *repairer) write(w io.Writer, out *image) error {
	if out.size != p.size {
		p.report.Changed = true
	}
	b, old := make([]byte, repairBuffer), make([]byte, repairBuffer)
	buffered := bufio.NewWriterSize(w, repairBuffer)
	for at := int64(0); at < out.size; at += repairBuffer {
		b := b[:min(repairBuffer, out.size-at)]
		if err := readFull(out, b, at); err != nil {
			return err
		}
		if !p.report.Changed {
			if err := readFull(p.input, old[:len(b)], at); err != nil {
				return err
			}
			p.report.Changed = !bytes.Equal(b, old[:len(b)])
		}
		if _, err := buffered.Write(b); err != nil {
			return err //nolint:wrapcheck // the error of the output, as it is
		}
	}
	return buffered.Flush() //nolint:wrapcheck // the error of the output, as it is
}

// readFull fills b from an offset.
func readFull(r io.ReaderAt, b []byte, off int64) error {
	n, err := r.ReadAt(b, off)
	if n == len(b) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// repairError puts a fault of the recovery data under ErrRepair, and keeps an
// error of the reader of the caller.
func repairError(err error) error {
	for _, kind := range []error{
		recovery.ErrPlan, recovery.ErrPrefix, recovery.ErrDamage, recovery.ErrShards, recovery.ErrShardSize,
		recovery.ErrDuplicate, recovery.ErrWorkspace, recovery.ErrRecord, recovery.ErrRecordSize, recovery.ErrVolume,
		recovery.ErrChecksum, recovery.ErrDisagree,
	} {
		if errors.Is(err, kind) {
			return &faultError{kind: ErrRepair, err: err}
		}
	}
	return err
}

// repairFault tells whether an error is a fault of the archive, so that a repair
// can go on in another way.
func repairFault(err error) bool { return ownError(err) || errors.Is(err, ErrRepair) }

// choose gives the view that parses: the one that a recovery record repaired in
// part, or the input. If none does, rebuild makes a new archive.
func (p *repairer) choose(partial *image, start int64, clean bool, rebuild func(*image, int64) (*image, error)) (*image, error) {
	if partial != nil {
		// The error can only be a fault of the archive, or show up again.
		if r, err := p.open(partial); err == nil && !r.Truncated {
			p.report.Repaired = p.found
			return partial, nil
		}
	}
	whole := new(image)
	whole.addInput(p.r, 0, p.size)
	if clean {
		return whole, nil
	}
	p.report.Rebuilt = true
	if partial != nil {
		_, at, err := findArchive(partial, partial.size)
		if err != nil {
			at = 0
		}
		if out, err := rebuild(partial, at); err == nil || !repairFault(err) {
			p.report.Repaired = p.found
			return out, err
		}
	}
	return rebuild(whole, start)
}

// open reads the headers of an archive.
func (p *repairer) open(m *image) (*Reader, error) { return NewReader(m, m.size, &p.opts) }

// image is an archive that is made of pieces of others.
type image struct {
	parts []imagePart
	size  int64
}

type imagePart struct {
	r     io.ReaderAt
	off   int64 // Where the piece starts in r.
	start int64 // Where the piece starts in the image.
	size  int64
	input bool // The piece is of the input, or of the image that is rebuilt.
}

func (m *image) add(r io.ReaderAt, off, size int64) {
	if size > 0 {
		m.parts = append(m.parts, imagePart{r: r, off: off, start: m.size, size: size})
		m.size += size
	}
}

// addInput adds a piece of one reader, which is the same in every call. A piece
// that continues the last one becomes part of it.
func (m *image) addInput(r io.ReaderAt, off, size int64) {
	if size <= 0 {
		return
	}
	if n := len(m.parts); n > 0 {
		if last := &m.parts[n-1]; last.input && last.off+last.size == off {
			last.size += size
			m.size += size
			return
		}
	}
	m.add(r, off, size)
	m.parts[len(m.parts)-1].input = true
}

func (m *image) addBytes(b []byte) { m.add(bytes.NewReader(b), 0, int64(len(b))) }

func (m *image) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 || off >= m.size {
		return 0, io.EOF
	}
	i, found := slices.BinarySearchFunc(m.parts, off, func(p imagePart, off int64) int {
		return int(min(max(p.start-off, -1), 1))
	})
	if !found {
		i--
	}
	n := 0
	for ; n < len(b) && i < len(m.parts); i++ {
		p := &m.parts[i]
		within := off + int64(n) - p.start
		piece := b[n:]
		piece = piece[:min(int64(len(piece)), p.size-within)]
		if err := readFull(p.r, piece, p.off+within); err != nil {
			return n, err
		}
		n += len(piece)
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// scratch gives a repair its storage: memory, and one temporary file once that
// is used up.
type scratch struct {
	store *storage
	file  TempFile
	end   int64
}

// alloc gives storage for size bytes.
func (s *scratch) alloc(size int64) (recovery.Storage, error) {
	if size <= s.store.free {
		s.store.free -= size
		return new(recovery.Memory), nil
	}
	if s.file == nil {
		f, err := s.store.file()
		if err != nil {
			return nil, err
		}
		s.file = f
	}
	r := &region{f: s.file, base: s.end}
	s.end += size
	return r, nil
}

// Close closes the temporary file.
func (s *scratch) Close() error {
	if s.file == nil {
		return nil
	}
	f := s.file
	s.file = nil
	return f.Close() //nolint:wrapcheck // the error of the temporary file, as it is
}

// region is a part of a temporary file.
type region struct {
	f    TempFile
	base int64
}

func (r *region) ReadAt(b []byte, off int64) (int, error) {
	return r.f.ReadAt(b, r.base+off) //nolint:wrapcheck // the error of the temporary file, as it is
}

func (r *region) WriteAt(b []byte, off int64) (int, error) {
	return r.f.WriteAt(b, r.base+off) //nolint:wrapcheck // the error of the temporary file, as it is
}
