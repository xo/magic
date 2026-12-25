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

// Package zlib registers the decoders of gzip and zlib data with
// github.com/xo/magic/compress, as the library zlib does in libmagic. Import
// it for its effect:
//
//	import _ "github.com/xo/magic/compress/zlib"
package zlib

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"errors"
	"io"

	"github.com/xo/magic/compress"
)

func init() {
	compress.Register(compress.Gzip, "zlib", gzipped)
	compress.Register(compress.Zlib, "zlib", zlibData)
}

// The flags of the header of gzip.
const (
	fhcrc    = 1 << 1
	fextra   = 1 << 2
	fname    = 1 << 3
	fcomment = 1 << 4
)

var errTooShort = errors.New("File too short") //nolint:staticcheck // the text of libmagic

// gzipped is uncompressgzipped of compress.c: it skips the header of gzip
// and inflates the deflate data after it. libmagic ignores the checksum at
// the end.
func gzipped(src []byte, limit int) ([]byte, error) {
	n := len(src)
	if n < 4 {
		return nil, errTooShort
	}
	flg := src[3]
	start := 10
	if flg&fextra != 0 {
		if start+1 >= n {
			return nil, errTooShort
		}
		start += 2 + int(src[start]) + int(src[start+1])*256
	}
	if flg&fname != 0 {
		for start < n && src[start] != 0 {
			start++
		}
		start++
	}
	if flg&fcomment != 0 {
		for start < n && src[start] != 0 {
			start++
		}
		start++
	}
	if flg&fhcrc != 0 {
		start += 2
	}
	if start >= n {
		return nil, errTooShort
	}
	return inflate(src[start:], limit)
}

// zlibData is uncompresszlib of compress.c with the header of zlib, which
// checks the Adler-32 at the end.
func zlibData(src []byte, limit int) ([]byte, error) {
	const header, preset = 2, 0x20
	if len(src) < header {
		return nil, nil
	}
	if src[1]&preset != 0 {
		// zlib reads the number of the dictionary first.
		if len(src) < header+4 {
			return nil, nil
		}
		return nil, errors.New("need dictionary")
	}
	r, err := zlib.NewReader(bytes.NewReader(src))
	if err != nil {
		// libmagic calls zlib only for a header that is valid.
		return nil, errors.New("incorrect header check")
	}
	out, ok, err := readMax(r, limit)
	if ok {
		return out, nil
	}
	if errors.Is(err, zlib.ErrChecksum) {
		return nil, errors.New("incorrect data check")
	}
	return inflateCut(src[header:], out, limit)
}

// inflate is one call of inflate of zlib on deflate data: what it can
// decode, at most limit bytes. Data that is cut short is not an error.
func inflate(src []byte, limit int) ([]byte, error) {
	out, ok, _ := readMax(flate.NewReader(bytes.NewReader(src)), limit)
	if ok {
		return out, nil
	}
	return inflateCut(src, out, limit)
}

// inflateCut gives the answer of zlib for deflate data that compress/flate
// did not read to its end. out is what compress/flate gave.
func inflateCut(src, out []byte, limit int) ([]byte, error) {
	n, fault := check(src, limit)
	if fault != "" {
		return nil, errors.New(fault)
	}
	if n > len(out) {
		// compress/flate waits for more bits than the last symbol has. With
		// zeros after the data, it gives that symbol too.
		pad := io.MultiReader(bytes.NewReader(src), bytes.NewReader(make([]byte, 8)))
		out, _, _ = readMax(flate.NewReader(pad), n)
	}
	return out[:min(n, len(out))], nil
}

// readMax reads r to its end or to limit bytes. It returns false with the
// error when r fails before that. zlib goes on after limit bytes until it
// needs room for one more, so a fault right after them counts.
func readMax(r io.Reader, limit int) ([]byte, bool, error) {
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)))
	if err == nil && len(out) == limit {
		var one [1]byte
		if _, err = io.ReadFull(r, one[:]); errors.Is(err, io.EOF) {
			err = nil
		}
	}
	return out, err == nil, err
}
