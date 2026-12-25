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
//
// Copyright (c) Meta Platforms, Inc. and affiliates.
// All rights reserved. Under the BSD license, in LICENSE.zstd.
//
// This file also translates the checks of the headers and of the sizes of
// lib/decompress/zstd_decompress.c and zstd_decompress_block.c, of zstd 1.6.0.

// Package zstd registers the decoder of zstd data with
// github.com/xo/magic/compress, as the library zstd does in libmagic. It is a
// module of its own, because it needs github.com/klauspost/compress (D28,
// D45). Import it for its effect:
//
//	import _ "github.com/xo/magic/compress/zstd"
package zstd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/xo/magic/compress"
)

func init() {
	compress.Register(compress.Zstd, "zstd", decode)
}

// code is a ZSTD_ErrorCode, which libmagic prints as "zstd error %d".
type code int

// Error implements error.
func (c code) Error() string { return fmt.Sprintf("zstd error %d", int(c)) }

// The codes that decode gives.
const (
	errPrefixUnknown    code = 10
	errFrameUnsupported code = 14
	errWindowTooLarge   code = 16
	errCorruption       code = 20
	errChecksumWrong    code = 22
	errDictCorrupted    code = 30
	errDictionary       code = 32
	errDstTooSmall      code = 70
	errSrcSizeWrong     code = 72
)

const (
	// maxWindow is the largest window that libzstd decodes by default,
	// 1 << ZSTD_WINDOWLOG_LIMIT_DEFAULT, for a frame that it does not hold
	// whole.
	maxWindow = 1 << 27
	// maxWindowLog is ZSTD_WINDOWLOG_MAX, the bound for every frame.
	maxWindowLog = 31
	// maxBlock is ZSTD_BLOCKSIZE_MAX.
	maxBlock = 1 << 17
	// minWindowLog is ZSTD_WINDOWLOG_ABSOLUTEMIN.
	minWindowLog = 10
)

// The types of a block. The type after these is not valid.
const (
	blockRaw = iota
	blockRLE
	blockPacked
)

// decode is uncompresszstd of compress.c: one call of
// ZSTD_decompressStream, which gives what it can decode of the first frame,
// at most limit bytes.
//
// decode reads the header of the frame and of each block itself, because
// the decoder goes on after the first frame, gives nothing of a block that
// is cut short, and checks the sizes in another order. The decoder gets a
// frame with a header that names no size, and the blocks that are whole.
func decode(src []byte, limit int) ([]byte, error) {
	f, err := readFrame(src)
	if err != nil || f == nil {
		return nil, err
	}
	// libzstd decodes a frame in one step when it holds the whole frame and
	// has room for the data. It does not check the window then.
	oneStep := f.oneStep(src, limit)
	switch {
	case f.dict:
		return nil, errDictionary
	case !oneStep && f.window > maxWindow:
		return nil, errWindowTooLarge
	}
	out, full, err := f.read(src, limit, false)
	if errors.Is(err, zstd.ErrCRCMismatch) {
		// The decoder drops the last block with this error. libzstd checks
		// the size of the data first.
		if out, _, _ = f.read(src, limit, true); !f.mismatch(len(out)) {
			return nil, errChecksumWrong
		}
	}
	switch {
	case err != nil:
		return nil, errCorruption
	case full && oneStep, !oneStep && f.overflows(len(out)):
		return nil, errDstTooSmall
	case full:
		return out, nil
	case f.bad:
		return nil, f.badBlock(len(out), limit, oneStep)
	case f.last && f.mismatch(len(out)):
		return nil, errCorruption
	}
	return append(out, f.rest[:min(len(f.rest), limit-len(out))]...), nil
}

// read decodes the blocks of f that src holds whole, and gives at most limit
// bytes. full reports whether the blocks give more than that. libzstd goes
// on until it needs room for one more byte, so a fault right after limit
// bytes counts.
func (f *frame) read(src []byte, limit int, ignoreChecksum bool) (out []byte, full bool, err error) {
	b := append(f.header(limit), src[f.start:f.end]...)
	if !f.last {
		// An empty last block ends the frame, so that the decoder meets no
		// end of data, and each of its errors is a fault.
		b = append(b, 0x01, 0, 0)
	}
	d, err := zstd.NewReader(bytes.NewReader(b),
		zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(1<<32),
		zstd.IgnoreChecksum(ignoreChecksum))
	if err != nil {
		return nil, false, err //nolint:wrapcheck // decode names the error by its kind
	}
	defer d.Close()
	if out, err = io.ReadAll(io.LimitReader(d, int64(limit))); err != nil || len(out) < limit {
		return out, false, err //nolint:wrapcheck // decode names the error by its kind
	}
	var one [1]byte
	if _, err = io.ReadFull(d, one[:]); errors.Is(err, io.EOF) {
		return out, false, nil
	}
	return out, err == nil, err //nolint:wrapcheck // decode names the error by its kind
}

// frame is a frame of zstd, as its headers describe it.
type frame struct {
	start, end int // the blocks that are whole, and the checksum
	window     uint64
	size       uint64 // the size of the data, if sized is set
	sized      bool
	checksum   bool
	dict       bool   // the frame needs a dictionary
	last       bool   // the last block is whole
	whole      bool   // the frame is whole, with its checksum
	bad        bool   // a block after end is not valid
	typ, over  int    // the type and the size of that block
	treeless   bool   // that block uses the Huffman table of an earlier one, and there is none
	rest       []byte // the data of a raw block after end that is cut short
}

// mismatch reports whether n bytes are not the size that the frame gives.
func (f *frame) mismatch(n int) bool { return f.sized && f.size != uint64(n) }

// oneStep reports whether src holds the whole frame, and limit has room for
// its data. As ZSTD_findFrameCompressedSize, it checks no size of a block.
func (f *frame) oneStep(src []byte, limit int) bool {
	_, err := frameSize(src)
	return err == nil && f.sized && f.size <= uint64(limit)
}

// buffer is ZSTD_decodingBufferSize_internal: the size of the buffer that
// libzstd decodes into when it does not decode in one step.
func (f *frame) buffer() uint64 {
	const overlength = 32 // WILDCOPY_OVERLENGTH
	window := max(f.window, 1<<minWindowLog)
	n := window + 2*min(f.window, maxBlock) + 2*overlength
	if f.sized {
		n = min(n, f.size)
	}
	return n
}

// overflows reports whether n bytes are more than the buffer of a frame
// that fits in its buffer.
func (f *frame) overflows(n int) bool {
	return f.sized && f.buffer() == f.size && uint64(n) > f.size
}

// badBlock names the fault of the block after n bytes of data. libzstd
// writes a block with a bad size when it has room for it, and checks the
// size after that.
func (f *frame) badBlock(n, limit int, oneStep bool) error {
	room := uint64(limit - n)
	if !oneStep {
		// The buffer starts again when it has no room for a block. How much
		// room is left then depends on each block before, so this takes the
		// whole buffer.
		if room = f.buffer(); uint64(n)+min(f.window, maxBlock) <= room || f.sized && room == f.size {
			room -= min(room, uint64(n))
		}
	}
	switch {
	case f.treeless:
		return errDictCorrupted
	case f.typ == blockRLE && f.window > 0 && uint64(f.over) > room, f.typ == blockRaw && oneStep && uint64(f.over) > room:
		return errDstTooSmall
	case f.typ == blockPacked && oneStep && f.over > 0:
		return errSrcSizeWrong
	}
	return errCorruption
}

// header returns the header of a frame with the same window, or one that
// holds limit bytes and a block if that is smaller, and with no size.
func (f *frame) header(limit int) []byte {
	const checksum = 0x04
	window := min(f.window, uint64(limit)+maxBlock)
	log := minWindowLog
	for 1<<log < window {
		log++
	}
	h := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, byte(log-minWindowLog) << 3}
	if f.checksum && f.whole {
		h[4] = checksum
	}
	return h
}

// readFrame is ZSTD_getFrameHeader_advanced, and the headers of the blocks
// as ZSTD_decompressContinue reads them. It returns nil when src does not
// hold the header of the frame, for which libzstd waits before it checks
// more than the magic.
func readFrame(src []byte) (*frame, error) {
	const magic = "\x28\xb5\x2f\xfd"
	if !strings.HasPrefix(magic, string(src[:min(len(src), len(magic))])) {
		return nil, errPrefixUnknown
	}
	n := headerSize(src)
	if len(src) < n {
		return nil, nil
	}
	fhd := src[4]
	if fhd&0x08 != 0 {
		return nil, errFrameUnsupported
	}
	f := &frame{start: n, checksum: fhd&0x04 != 0}
	p := 5
	single := fhd&0x20 != 0
	if !single {
		log := minWindowLog + int(src[p]>>3)
		if log > maxWindowLog {
			return nil, errWindowTooLarge
		}
		f.window = 1<<log + 1<<log/8*uint64(src[p]&7)
		p++
	}
	for range [4]int{0, 1, 2, 4}[fhd&3] {
		f.dict = f.dict || src[p] != 0
		p++
	}
	if p < n {
		f.sized = true
		for i, c := range src[p:n] {
			f.size |= uint64(c) << (8 * i)
		}
		if n-p == 2 {
			f.size += 256
		}
	}
	if single {
		f.window = f.size
	}
	f.blocks(src)
	return f, nil
}

// blocks finds the end of the last block that src holds whole.
func (f *frame) blocks(src []byte) {
	const (
		header, checksum                 = 3, 4
		minPacked                        = 2 // MIN_CBLOCK_SIZE
		literalsPacked, literalsTreeless = 2, 3
	)
	// libzstd raises a window that is too small only after it has set the
	// size of a block.
	largest := min(f.window, maxBlock)
	table := false
	for p := f.start; ; {
		f.end = p
		if len(src)-p < header {
			return
		}
		h := int(src[p]) | int(src[p+1])<<8 | int(src[p+2])<<16
		last, typ, size := h&1 != 0, h>>1&3, h>>3
		if typ == blockRLE {
			if uint64(size) > largest {
				f.bad, f.typ, f.over = len(src)-p > header, typ, size
				return
			}
			size = 1
		}
		p += header
		if typ > blockPacked || uint64(size) > largest || typ == blockPacked && size == 0 {
			f.bad, f.typ, f.over = true, typ, size
			return
		}
		if len(src)-p < size {
			if typ == blockRaw {
				f.rest = src[p:]
			}
			return
		}
		if typ == blockPacked && size >= minPacked {
			switch literals := src[p] & 3; {
			case literals == literalsTreeless && !table:
				f.bad, f.typ, f.treeless = true, typ, true
				return
			case literals == literalsPacked:
				table = true
			}
		}
		p += size
		if !last {
			continue
		}
		f.end, f.last = p, true
		switch {
		case !f.checksum:
			f.whole = true
		case len(src)-p >= checksum:
			f.end, f.whole = p+checksum, true
		}
		return
	}
}

// headerSize is ZSTD_frameHeaderSize: the size of the header of the frame
// at the start of src, from its descriptor.
func headerSize(src []byte) int {
	if len(src) < 5 {
		return 5
	}
	fhd := src[4]
	dictSize := [4]int{0, 1, 2, 4}[fhd&3]
	single := int(fhd >> 5 & 1)
	fcsID := fhd >> 6
	fcsSize := [4]int{0, 2, 4, 8}[fcsID]
	n := 4 + 1 + (1 - single) + dictSize + fcsSize
	if single == 1 && fcsID == 0 {
		n++
	}
	return n
}
