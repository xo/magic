// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/crypto/reader.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74), and changes it:
// it leaves out the salvage of cut volumes, and it adds the writer.

package crypto

import (
	"errors"
	"io"
)

// window is the most that a Reader or a Writer holds.
const window = 64 << 10

// errCut reports a RAR 1.5 to 4.x member that ends inside a cipher block.
var errCut = errors.New("RAR encrypted payload is not block aligned")

// errClosed reports a write after Close.
var errClosed = errors.New("writing to a closed cipher writer")

// Reader decrypts the packed data of a member as it is read.
type Reader struct {
	r   io.Reader
	c   StreamCipher
	err error

	// buf[pos:plain] is decrypted and not yet read. buf[plain:end] is less
	// than a block of ciphertext.
	buf             []byte
	pos, plain, end int
}

// NewReader decrypts what r holds. A block cipher fails at data that ends
// inside a block: the reader gives every whole block, and then the error. For
// RAR 5 it wraps io.ErrUnexpectedEOF.
//
// A block cipher reads ahead up to 64 KiB, so r must end where the member
// does.
func NewReader(r io.Reader, c StreamCipher) *Reader {
	return &Reader{r: r, c: c}
}

// Reset starts the reader again on other data, and keeps its buffer.
func (r *Reader) Reset(src io.Reader, c StreamCipher) {
	*r = Reader{r: src, c: c, buf: r.buf}
}

// Read gives decrypted data.
func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.c.blockLen() == 1 {
		n, err := r.r.Read(p)
		if err := r.c.Decrypt(p[:n]); err != nil {
			return 0, err
		}
		return n, err //nolint:wrapcheck // the error of the reader, as it is
	}
	if r.pos == r.plain {
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf[r.pos:r.plain])
	r.pos += n
	return n, nil
}

// fill decrypts more, once everything decrypted was read. It stops at one
// whole block, so that a source with short reads never waits for more than
// the reader needs.
func (r *Reader) fill() error {
	if r.buf == nil {
		r.buf = make([]byte, window)
	}
	r.end = copy(r.buf, r.buf[r.plain:r.end])
	r.pos, r.plain = 0, 0
	block := r.c.blockLen()
	for empty := 0; r.end < block; {
		if r.err != nil {
			if errors.Is(r.err, io.EOF) && r.end != 0 {
				r.err = r.c.cutBlock()
				r.end = 0
			}
			return r.err
		}
		var n int
		n, r.err = r.r.Read(r.buf[r.end:])
		r.end += n
		if n > 0 {
			empty = 0
		} else if empty++; empty == 100 && r.err == nil {
			r.err = io.ErrNoProgress
		}
	}
	whole := r.end - r.end%block
	if err := r.c.Decrypt(r.buf[:whole]); err != nil {
		r.err = err
		return err
	}
	r.plain = whole
	return nil
}

// Writer encrypts the packed data of a member as it is written.
type Writer struct {
	w   io.Writer
	c   StreamCipher
	err error
	n   int64

	buf []byte
	end int
}

// NewWriter encrypts what is written to it, and writes that to w.
func NewWriter(w io.Writer, c StreamCipher) *Writer {
	return &Writer{w: w, c: c}
}

// Write encrypts p. The last bytes wait until a buffer is full or until Close.
func (w *Writer) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.buf == nil && len(p) > 0 {
		w.buf = make([]byte, window)
	}
	done := 0
	for done < len(p) {
		n := copy(w.buf[w.end:], p[done:])
		w.end += n
		done += n
		if w.end == len(w.buf) {
			if err := w.flush(); err != nil {
				return done, err
			}
		}
	}
	return done, nil
}

// Close pads the last block of a block cipher with zeros, and writes it. It
// does not close the writer below.
func (w *Writer) Close() error {
	if w.err != nil {
		if errors.Is(w.err, errClosed) {
			return nil
		}
		return w.err
	}
	for w.end%w.c.blockLen() != 0 {
		w.buf[w.end] = 0
		w.end++
	}
	if err := w.flush(); err != nil {
		return err
	}
	w.err = errClosed
	return nil
}

// Written gives the encrypted bytes that went to the writer below. After Close
// it is the packed size that the header of the member stores.
func (w *Writer) Written() int64 { return w.n }

func (w *Writer) flush() error {
	if w.end == 0 {
		return nil
	}
	if w.err = w.c.Encrypt(w.buf[:w.end]); w.err != nil {
		return w.err
	}
	var n int
	n, w.err = w.w.Write(w.buf[:w.end])
	w.n += int64(n)
	if w.err == nil && n < w.end {
		w.err = io.ErrShortWrite
	}
	w.end = 0
	return w.err
}
