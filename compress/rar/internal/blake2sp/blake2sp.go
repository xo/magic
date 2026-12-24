// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This package translates src/rar50/blake2sp.rs and src/simd/blake2s.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: the rounds are written out for one leaf, without vectors.

// Package blake2sp holds BLAKE2sp, the file hash of RAR 5. It is a tree of
// eight BLAKE2s leaves under one root, and each leaf takes every eighth block
// of the input.
package blake2sp

import (
	"encoding/binary"
	"hash"
)

const (
	// Size is the length of the hash in bytes.
	Size = 32
	// BlockSize is the block of one leaf.
	BlockSize = 64

	leaves = 8
	stripe = leaves * BlockSize
	// hold is the most that can follow a stripe while a leaf can still end in
	// that stripe. With more, every leaf has a later block.
	hold = stripe - BlockSize

	set = ^uint32(0)
)

// iv is the start of BLAKE2s, from RFC 7693 section 2.6.
var iv = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

// Hash is the state of one hash. It implements hash.Hash. The zero value is
// not ready: use New.
type Hash struct {
	// Each leaf took count bytes.
	leaf  [leaves][8]uint32
	count uint64

	// The last bytes wait here, because the last block of a leaf has a flag.
	buf [2 * stripe]byte
	n   int
}

var _ hash.Hash = (*Hash)(nil)

// New starts a hash.
func New() *Hash {
	h := new(Hash)
	h.Reset()
	return h
}

// Sum256 gives the hash of data.
func Sum256(data []byte) [Size]byte {
	var h Hash
	h.Reset()
	h.write(data)
	return h.sum()
}

// Size gives the length of the hash.
func (h *Hash) Size() int { return Size }

// BlockSize gives the length of one stripe, a block for each leaf. Writes of
// a multiple of it are the fastest.
func (h *Hash) BlockSize() int { return stripe }

// Reset starts the hash again.
func (h *Hash) Reset() {
	for i := range h.leaf {
		h.leaf[i] = node(uint32(i), 0)
	}
	h.count = 0
	h.n = 0
}

// Write adds data to the hash. It never fails.
func (h *Hash) Write(p []byte) (int, error) {
	h.write(p)
	return len(p), nil
}

// Sum appends the hash of the data so far to b. More data can follow.
func (h *Hash) Sum(b []byte) []byte {
	sum := h.sum()
	return append(b, sum[:]...)
}

func (h *Hash) write(p []byte) {
	if h.n > 0 {
		n := copy(h.buf[h.n:], p)
		h.n += n
		p = p[n:]
		if len(p) == 0 {
			return
		}
		// The buffer is full, so every leaf has a block after the first stripe.
		h.absorb(h.buf[:stripe])
		if len(p) <= hold {
			copy(h.buf[:], h.buf[stripe:])
			h.n = stripe + copy(h.buf[stripe:], p)
			return
		}
		h.absorb(h.buf[stripe:])
		h.n = 0
	}
	if len(p) > stripe+hold {
		n := (len(p) - hold - 1) / stripe * stripe
		h.absorb(p[:n])
		p = p[n:]
	}
	h.n = copy(h.buf[:], p)
}

// absorb mixes whole stripes in, none of which holds the last block of a leaf.
func (h *Hash) absorb(p []byte) {
	for i := range h.leaf {
		state, count := &h.leaf[i], h.count
		for at := i * BlockSize; at < len(p); at += stripe {
			count += BlockSize
			compress(state, (*[BlockSize]byte)(p[at:]), count, 0, 0)
		}
	}
	h.count += uint64(len(p) / leaves)
}

// sum ends a copy of each leaf, and hashes the eight results in the root.
func (h *Hash) sum() [Size]byte {
	var digests [leaves * Size]byte
	for i := range h.leaf {
		state, count := h.leaf[i], h.count
		at := i * BlockSize
		if h.n > stripe+at {
			count += BlockSize
			compress(&state, (*[BlockSize]byte)(h.buf[at:]), count, 0, 0)
			at += stripe
		}
		var block [BlockSize]byte
		if at < h.n {
			count += uint64(copy(block[:], h.buf[at:h.n]))
		}
		var lastNode uint32
		if i == leaves-1 {
			lastNode = set
		}
		compress(&state, &block, count, set, lastNode)
		put(digests[i*Size:], &state)
	}

	root := node(0, 1)
	for at := 0; at < len(digests)-BlockSize; at += BlockSize {
		compress(&root, (*[BlockSize]byte)(digests[at:]), uint64(at+BlockSize), 0, 0)
	}
	last := (*[BlockSize]byte)(digests[len(digests)-BlockSize:])
	compress(&root, last, uint64(len(digests)), set, set)
	var out [Size]byte
	put(out[:], &root)
	return out
}

// node starts a node of the tree from its parameters: a hash of 32 bytes, 8
// leaves, a depth of 2 and inner hashes of 32 bytes.
func node(offset, depth uint32) [8]uint32 {
	h := iv
	h[0] ^= Size | leaves<<16 | 2<<24
	h[2] ^= offset
	h[3] ^= depth<<16 | Size<<24
	return h
}

func put(b []byte, h *[8]uint32) {
	for i, word := range h {
		binary.LittleEndian.PutUint32(b[4*i:], word)
	}
}
