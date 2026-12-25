package rar

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// TempFile is a file that a Writer keeps data in for a while. An *os.File is
// one.
type TempFile interface {
	io.ReaderAt
	io.WriterAt
	io.Closer
}

// spoolChunk is the unit of the memory of a spool.
const spoolChunk = 64 << 10

// storage gives the spools of a Writer their memory, and temporary files once
// that is used up. Spools on several goroutines can share it.
type storage struct {
	mu   sync.Mutex
	free int64 // The bytes of memory that are left.
	dir  string
	open func() (TempFile, error) // The hook of the caller, or nil.
}

// newStorage makes the storage that the options ask for.
func newStorage(o *WriterOptions) *storage {
	free := o.MaxMemory
	if free == 0 {
		free = defaultMemory
	}
	return &storage{free: max(free, 0), dir: o.TempDir, open: o.TempFile}
}

// take takes n bytes of memory, and tells whether there were enough.
func (s *storage) take(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > s.free {
		return false
	}
	s.free -= n
	return true
}

// give gives n bytes of memory back.
func (s *storage) give(n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.free += n
}

// file opens a temporary file. The hook of the caller never has two calls at the
// same time.
func (s *storage) file() (TempFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open != nil {
		return s.open()
	}
	f, err := os.CreateTemp(s.dir, "rar-*")
	if err != nil {
		return nil, fmt.Errorf("rar: making a temporary file: %w", err)
	}
	return removedFile{f}, nil
}

// removedFile is a temporary file of the package. Close removes it.
type removedFile struct{ *os.File }

func (f removedFile) Close() error {
	return errors.Join(f.File.Close(), os.Remove(f.Name()))
}

// spool holds data that is written at its end and read anywhere. It starts in
// memory, and moves to a temporary file once the storage has no memory left.
type spool struct {
	s      *storage
	size   int64
	chunks [][]byte
	file   TempFile
}

func (p *spool) Write(b []byte) (int, error) {
	if p.file == nil {
		if n := (p.size + int64(len(b)) + spoolChunk - 1) / spoolChunk; !p.grow(int(n)) {
			if err := p.spill(); err != nil {
				return 0, err
			}
		}
	}
	if p.file != nil {
		n, err := p.file.WriteAt(b, p.size)
		p.size += int64(n)
		return n, err //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	for rest := b; len(rest) > 0; {
		n := copy(p.chunks[p.size/spoolChunk][p.size%spoolChunk:], rest)
		p.size += int64(n)
		rest = rest[n:]
	}
	return len(b), nil
}

// grow takes memory for n chunks, and tells whether there was enough.
func (p *spool) grow(n int) bool {
	if !p.s.take(int64(max(n-len(p.chunks), 0)) * spoolChunk) {
		return false
	}
	for len(p.chunks) < n {
		p.chunks = append(p.chunks, make([]byte, spoolChunk))
	}
	return true
}

// spill moves the data to a temporary file, and gives the memory back.
func (p *spool) spill() error {
	f, err := p.s.file()
	if err != nil {
		return err
	}
	p.file = f
	for at := int64(0); at < p.size; at += spoolChunk {
		if _, err := f.WriteAt(p.chunks[at/spoolChunk][:min(p.size-at, spoolChunk)], at); err != nil {
			return err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
	}
	p.s.give(int64(len(p.chunks)) * spoolChunk)
	p.chunks = nil
	return nil
}

func (p *spool) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 || off >= p.size {
		return 0, io.EOF
	}
	short := int64(len(b)) > p.size-off
	if short {
		b = b[:p.size-off]
	}
	n := 0
	if p.file != nil {
		var err error
		if n, err = p.file.ReadAt(b, off); n < len(b) {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}
	} else {
		for n < len(b) {
			at := off + int64(n)
			n += copy(b[n:], p.chunks[at/spoolChunk][at%spoolChunk:])
		}
	}
	if short {
		return n, io.EOF
	}
	return n, nil
}

// truncate drops the data after size. The next write goes there.
func (p *spool) truncate(size int64) {
	p.size = size
}

// writeTo copies the data from off on to w, n bytes of it.
func (p *spool) writeTo(w io.Writer, off, n int64) error {
	_, err := io.CopyN(w, io.NewSectionReader(p, off, n), n)
	return err //nolint:wrapcheck // the error of the reader, as it is
}

// Close gives the memory back, or closes the temporary file.
func (p *spool) Close() error {
	p.s.give(int64(len(p.chunks)) * spoolChunk)
	p.chunks, p.size = nil, 0
	if p.file == nil {
		return nil
	}
	f := p.file
	p.file = nil
	return f.Close() //nolint:wrapcheck // the error of the output, as it is
}

// patch writes b over data that is there.
func (p *spool) patch(b []byte, off int64) error {
	if p.file != nil {
		_, err := p.file.WriteAt(b, off)
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	for len(b) > 0 {
		n := copy(p.chunks[off/spoolChunk][off%spoolChunk:], b)
		b, off = b[n:], off+int64(n)
	}
	return nil
}
