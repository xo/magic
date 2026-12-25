// Copyright (c) Ian F. Darwin 1986-1995.
// Software written by Ian F. Darwin and others;
// maintained 1995-present by Christos Zoulas and others.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice immediately at the beginning of the file, without modification,
//    this list of conditions, and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR
// ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
// This file translates src/compress.c of file to Go, at the commit that
// docs/upstream/upstreams.tsv names (D29, D48).

// Package bzip2 registers the decoder of bzip2 data with
// github.com/xo/magic/compress, as the library bzlib does in libmagic.
// Import it for its effect:
//
//	import _ "github.com/xo/magic/compress/bzip2"
package bzip2

import (
	"compress/bzip2"
	"errors"
	"fmt"
	"io"

	"github.com/xo/magic/compress"
)

func init() {
	compress.Register(compress.Bzip2, "bzlib", decode)
}

// The errors of libbz2 that libmagic prints. libbz2 gives
// BZ_DATA_ERROR_MAGIC for the header of the stream only, and BZ_DATA_ERROR
// for every other fault.
const (
	bzDataError      = -4
	bzDataErrorMagic = -5
)

// decode is uncompressbzlib of compress.c: one call of BZ2_bzDecompress,
// which gives the blocks that it can decode, at most limit bytes, and stops
// at the end of the first stream.
func decode(src []byte, limit int) ([]byte, error) {
	const header = 4 // "BZh" and the level
	if len(src) >= header && (src[3] < '1' || src[3] > '9') {
		return nil, bunzipError(bzDataErrorMagic)
	}
	r := bzip2.NewReader(&firstStream{src: src})
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)))
	if err == nil && len(out) == limit {
		// libbz2 goes on until it needs room for one more byte, so a fault
		// right after limit bytes counts.
		var one [1]byte
		if _, err = io.ReadFull(r, one[:]); errors.Is(err, io.EOF) {
			err = nil
		}
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, bunzipError(bzDataError)
	}
	return out, nil
}

func bunzipError(code int) error {
	return fmt.Errorf("bunzip error %d", code)
}

// firstStream gives the bytes of the first stream of src, and then io.EOF.
// compress/bzip2 goes on with the data after a stream, and fails when that
// is not another stream. The magic at the end of a stream can start at any
// bit. After it come 32 bits of the checksum, and zeros to the next byte.
type firstStream struct {
	src  []byte
	last uint64 // the last 8 bytes
	end  int    // the bytes to give after the magic, or 0 before it
}

// ReadByte implements io.ByteReader, which compress/bzip2 reads from.
func (r *firstStream) ReadByte() (byte, error) {
	const (
		magic = 0x177245385090
		size  = 48
	)
	if len(r.src) == 0 {
		return 0, io.EOF
	}
	c := r.src[0]
	r.src = r.src[1:]
	if r.end > 0 {
		if r.end--; r.end == 0 {
			r.src = nil
		}
		return c, nil
	}
	r.last = r.last<<8 | uint64(c)
	for bit := range 8 {
		if r.last>>bit&(1<<size-1) == magic {
			r.end = 4
		}
	}
	return c, nil
}

// Read implements io.Reader. compress/bzip2 calls ReadByte.
func (r *firstStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = c
	return 1, nil
}
