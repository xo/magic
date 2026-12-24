// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/match_finder.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package match

import (
	"encoding/binary"
	"math/bits"
)

// Finder is a hash chain. A table maps the hash of the first bytes at a
// position to the newest position with that hash, and each position links to
// the one before it with the same hash. A walk gives the candidates from the
// nearest to the farthest:
//
//	for c := f.First(input, pos); c != NoPosition; c = f.Previous(c) {
//
// The finder holds one link for each position of its window. The caller must
// not take a candidate that is farther back than the window.
type Finder struct {
	head []uint32
	prev []uint32
	mask int
	bits uint
	min  int
	// newest is the highest position that was inserted.
	newest int
}

// NewFinder makes a finder that hashes size bytes, which is 3, 4, 6 or 32, and
// keeps the last window positions.
func NewFinder(size, window int) *Finder {
	return newFinder(size, window, finderBits(size))
}

// NewFinderForReach makes a finder with more heads for a longer reach, which
// keeps other strings out of each chain.
func NewFinderForReach(size, window, reach int) *Finder {
	return newFinder(size, window, reachBits(size, reach))
}

func newFinder(size, window int, n uint) *Finder {
	window = ceilPower(window)
	f := &Finder{
		head: make([]uint32, 1<<n),
		prev: make([]uint32, window),
		mask: window - 1,
		bits: n,
		min:  size,
	}
	fill(f.head, noLink)
	return f
}

// FinderBytes gives the bytes that NewFinderForReach allocates in rars. Some
// encoders choose the size of a batch by it.
func FinderBytes(size, window, reach int) int64 {
	return (int64(ceilPower(window)) + 1<<reachBits(size, reach)) * 4
}

// finderBits gives the bits of the hash of size bytes.
func finderBits(size int) uint {
	switch size {
	case 3:
		return 16
	case 4, 6, 32:
		return 17
	}
	panic("match: a finder hashes 3, 4, 6 or 32 bytes")
}

// reachBits gives the bits of the hash for a reach.
func reachBits(size, reach int) uint {
	most, slack := uint(20), uint(0)
	if size == 32 {
		most, slack = 23, 1
	}
	n := uint(bits.TrailingZeros(uint(ceilPower(reach)))) + slack
	if n > most {
		n = most
	}
	return max(finderBits(size), n)
}

// ceilPower gives the lowest power of two that is not below n.
func ceilPower(n int) int {
	if n <= 1 {
		return 1
	}
	return 1 << bits.Len(uint(n-1))
}

// fill sets each value of s to v.
func fill[T any](s []T, v T) {
	for i := range s {
		s[i] = v
	}
}

// Reset drops every position, and keeps the memory.
func (f *Finder) Reset() {
	fill(f.head, noLink)
	f.newest = 0
}

func (f *Finder) hash(input []byte, pos int) int {
	if f.min == 4 {
		return int((binary.LittleEndian.Uint32(input[pos:]) * mixer) >> (32 - f.bits))
	}
	return f.hashOther(input, pos)
}

func (f *Finder) hashOther(input []byte, pos int) int {
	switch f.min {
	case 3:
		p := input[pos : pos+3]
		return Mix(uint32(p[0])|uint32(p[1])<<8|uint32(p[2])<<16, f.bits)
	case 6:
		var v uint64
		if pos+8 <= len(input) {
			v = binary.LittleEndian.Uint64(input[pos:]) & 0xffff_ffff_ffff
		} else {
			v = uint64(binary.LittleEndian.Uint32(input[pos:])) |
				uint64(binary.LittleEndian.Uint16(input[pos+4:]))<<32
		}
		return int((v * wideMixer) >> (64 - f.bits))
	}
	var h uint64
	for p := input[pos : pos+32]; len(p) >= 8; p = p[8:] {
		h = (h ^ binary.LittleEndian.Uint64(p)) * wideMixer
	}
	return Mix(uint32(h^h>>32), f.bits)
}

// Insert makes pos a candidate of the positions after it. It leaves out a
// position that is too close to the end of input.
func (f *Finder) Insert(input []byte, pos int) {
	if pos+f.min > len(input) {
		return
	}
	h := f.hash(input, pos)
	f.prev[pos&f.mask] = f.head[h]
	f.head[h] = uint32(pos)
	if pos > f.newest {
		f.newest = pos
	}
}

// InsertAndFirst inserts pos, and gives the first candidate before it. The
// positions must come in order, and input must hold the bytes of the hash.
func (f *Finder) InsertAndFirst(input []byte, pos int) int {
	h := f.hash(input, pos)
	link := f.head[h]
	f.prev[pos&f.mask] = link
	f.head[h] = uint32(pos)
	f.newest = pos
	// A search after the insertion sees the sentinel here.
	if uint32(pos) == noLink {
		return NoPosition
	}
	if older := resolve(pos, link); older < pos {
		return older
	}
	return NoPosition
}

// First gives the newest candidate for pos, or NoPosition. input must hold the
// bytes of the hash at pos.
func (f *Finder) First(input []byte, pos int) int {
	return resolve(f.newest, f.head[f.hash(input, pos)])
}

// FirstBefore gives the first candidate of pos that is before limit, in a
// finder that holds pos and positions after it.
func (f *Finder) FirstBefore(pos, limit int) int {
	c := f.Previous(pos)
	for c != NoPosition && c >= limit {
		c = f.Previous(c)
	}
	return c
}

// Previous gives the candidate after c, which is older, or NoPosition.
func (f *Finder) Previous(c int) int {
	link := f.prev[c&f.mask]
	if link == noLink {
		return NoPosition
	}
	// A link that does not step back is one whose slot was used again.
	older := f.newest - int(uint32(f.newest)-link)
	if older >= c {
		return NoPosition
	}
	return older
}
