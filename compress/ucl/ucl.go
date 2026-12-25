// Copyright (c) 2026 binwalk-ng contributors. Under the MIT license, in LICENSE.
//
// This file translates src/ucl.rs of the crate qnx-ifs 0.2.0 of binwalk-ng.

// Package ucl decodes NRV2B, a method of the UCL compressor, which the images
// of QNX IFS use. It decodes the form that takes its flag bits from single
// bytes.
//
// NRV2B is an LZ77 encoding of bytes. The flag bits and the bytes are in one
// stream. A flag bit of 1 is a literal, which is the next byte. A flag bit of
// 0 is a match, or the end of the block. The distance and the length of a
// match are numbers of a variable count of flag bits.
//
// It is not a format of libmagic, so the package does not register with
// github.com/xo/magic/compress. The code is a port of the decoder of the crate
// qnx-ifs of binwalk-ng, which is under the MIT license, and which was written
// without the source of UCL. No code of UCL, which is under the GPL, was read
// or copied.
//
// The port differs from the crate in one place. On an error, the crate drops
// the output of the block, and the port returns it.
package ucl

import (
	"errors"
	"fmt"
	"math"
)

// The errors of DecodeNRV2B. DecodeNRV2B wraps them with the fault.
var (
	// ErrCorrupt reports data that NRV2B does not allow, such as a match from
	// before the start of the block, or bytes after its end.
	ErrCorrupt = errors.New("ucl: corrupt data")
	// ErrLimit reports a block that decodes to more bytes than the limit.
	ErrLimit = errors.New("ucl: data over the limit")
)

// maxOffsetCode is the largest number that names a distance.
const maxOffsetCode = 0xFFFFFF + 3

// DecodeNRV2B appends the decoded bytes of the block src to dst, and returns
// the extended slice. It appends at most limit bytes. When the block is
// longer, it appends the first limit bytes and returns an error that wraps
// ErrLimit. When the block is damaged, it returns the bytes that it decoded
// before the fault and an error that wraps ErrCorrupt.
//
// The code for the end of the block must be the end of src. A block decodes
// by itself. A match can reach back to the start of the block, never into the
// bytes of dst before it.
func DecodeNRV2B(dst, src []byte, limit int) ([]byte, error) {
	start := len(dst)
	limit = max(limit, 0)
	r := &bitReader{src: src}
	last := uint32(1) // the distance of the last match
	for {
		literal := r.bit() == 1
		if literal {
			c := r.byte()
			if r.short {
				return dst, errShort()
			}
			if len(dst)-start >= limit {
				return dst, fmt.Errorf("%w: %d bytes", ErrLimit, limit)
			}
			dst = append(dst, c)
			continue
		}
		dist, end, err := r.distance(last)
		if err != nil {
			return dst, err
		}
		if end {
			break
		}
		last = dist
		n, ok := r.length(limit)
		if r.short {
			return dst, errShort()
		}
		if dist > 0x0D00 {
			n++
		}
		if uint64(dist) > uint64(len(dst)-start) {
			return dst, fmt.Errorf("%w: a match from %d bytes back, and the block has %d", ErrCorrupt, dist, len(dst)-start)
		}
		// A match copies one byte more than its length.
		room := limit - (len(dst) - start)
		over := !ok || n+1 > int64(room)
		if !over {
			room = int(n + 1)
		}
		// The copy can overlap the bytes that it appends, so it goes by at
		// most dist bytes at a time.
		for room > 0 {
			from := len(dst) - int(dist)
			k := min(room, int(dist))
			dst = append(dst, dst[from:from+k]...)
			room -= k
		}
		if over {
			return dst, fmt.Errorf("%w: %d bytes", ErrLimit, limit)
		}
	}
	if r.p != len(src) {
		return dst, fmt.Errorf("%w: %d bytes after the end of the block", ErrCorrupt, len(src)-r.p)
	}
	return dst, nil
}

func errShort() error {
	return fmt.Errorf("%w: the block has no end", ErrCorrupt)
}

// bitReader reads the flag bits and the bytes of a block. The flag bits come
// from a byte of the block, the high bit first. The next byte that it reads
// follows that one. A read past the end sets short, and gives ones.
type bitReader struct {
	src   []byte
	p     int
	cache byte
	left  int // the bits of cache that are not read
	short bool
}

func (r *bitReader) byte() byte {
	if r.p == len(r.src) {
		r.short = true
		return 0xFF
	}
	r.p++
	return r.src[r.p-1]
}

func (r *bitReader) bit() uint32 {
	if r.left == 0 {
		r.cache = r.byte()
		r.left = 8
	}
	r.left--
	return uint32(r.cache>>r.left) & 1
}

// distance is the loop of decode_block that reads the distance of a match,
// and resolve_match_offset. The number starts with a bit of 1, and each other
// bit of it has a flag bit after it, which is 1 at the last one. It reports
// the end of the block.
func (r *bitReader) distance(last uint32) (uint32, bool, error) {
	code := uint32(1)
	for done := false; !done; {
		code = code<<1 | r.bit()
		if code > maxOffsetCode {
			return 0, false, fmt.Errorf("%w: a distance over the largest one", ErrCorrupt)
		}
		done = r.bit() == 1
	}
	if code == 2 {
		if r.short {
			return 0, false, errShort()
		}
		return last, false, nil
	}
	d := (code-3)<<8 | uint32(r.byte())
	if r.short {
		return 0, false, errShort()
	}
	if d == math.MaxUint32 {
		return 0, true, nil
	}
	return d + 1, false, nil
}

// length is the part of decode_block that reads the length of a match. It
// reports false for a length that is over limit.
func (r *bitReader) length(limit int) (int64, bool) {
	if n := r.bit()<<1 | r.bit(); n != 0 {
		return int64(n), true
	}
	n := int64(1)
	for done := false; !done; {
		n = n<<1 | int64(r.bit())
		if n > int64(limit) {
			return n, false
		}
		done = r.bit() == 1
	}
	return n + 2, true
}
