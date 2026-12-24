// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This package translates src/codec/match_finder.rs, noise.rs, chain_links.rs,
// packed_chain.rs, lazy_parse.rs, byte_stats.rs, lz_slots.rs, huffman.rs,
// bit_writer.rs and fast.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: only the results of
// one thread are kept, and the chains and trees store plain 32-bit links.

// Package match holds what the encoders of RAR archives share: the finders of
// matches, the Huffman codes and the bit writer.
package match

import (
	"encoding/binary"
	"math"
	"math/bits"
)

// NoPosition is the position that a finder gives when it has no candidate. It
// is above every position.
const NoPosition = math.MaxInt

// noLink is NoPosition as a finder stores it. A position whose low 32 bits are
// all set looks the same, and ends its chain one link early.
const noLink = math.MaxUint32

// mixer is the multiplier of the hashes of up to four bytes, and wideMixer of
// the longer ones.
const (
	mixer     = 0x9e37_79b1
	wideMixer = 0x9e37_79b9_7f4a_7c15
)

// Mix hashes value to n bits.
func Mix(value uint32, n uint) int {
	return int((value * mixer) >> (32 - n))
}

// resolve gives the position that a stored link names. newest is the newest
// position that the finder holds, and no link names a newer one.
func resolve(newest int, link uint32) int {
	if link == noLink {
		return NoPosition
	}
	return newest - int(uint32(newest)-link)
}

// Length gives how many bytes at pos repeat those distance back, up to limit
// and the end of input. distance is from 1 to pos.
func Length(input []byte, pos, distance, limit int) int {
	if pos >= len(input) || limit <= 0 {
		return 0
	}
	a := input[pos:]
	if limit < len(a) {
		a = a[:limit]
	}
	b := input[pos-distance:]
	b = b[:len(a)]
	n := 0
	for ; len(a)-n >= 8; n += 8 {
		x := binary.LittleEndian.Uint64(a[n:]) ^ binary.LittleEndian.Uint64(b[n:])
		if x != 0 {
			return n + bits.TrailingZeros64(x)>>3
		}
	}
	for n < len(a) && a[n] == b[n] {
		n++
	}
	return n
}
