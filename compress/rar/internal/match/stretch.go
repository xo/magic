// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/match_finder.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package match

import "math/bits"

// Stretches tells where the same long stretch of bytes last began. A search
// that stops at a match that is long enough gives the nearest copy, and a copy
// farther back can go on for longer. The positions must come in order.
type Stretches struct {
	table []uint32
	shift uint
	span  int
	// firstWeight is the weight of the first byte of a stretch.
	firstWeight uint64
	hash        uint64
	// at is the position of hash, or -1.
	at int
}

// NewStretches makes an index of the stretches of span bytes in a window.
func NewStretches(window, span int) *Stretches {
	slots := stretchSlots(window)
	weight := uint64(1)
	for range span - 1 {
		weight *= wideMixer
	}
	s := &Stretches{
		table:       make([]uint32, slots),
		shift:       uint(64 - bits.TrailingZeros(uint(slots))),
		span:        span,
		firstWeight: weight,
		at:          -1,
	}
	fill(s.table, noLink)
	return s
}

func (s *Stretches) slot(hash uint64) int {
	return int((hash * wideMixer) >> s.shift)
}

// Insert takes pos in, and gives the newest position before it whose stretch
// has the same hash, or NoPosition. The caller must compare the bytes.
func (s *Stretches) Insert(input []byte, pos int) int {
	end := pos + s.span
	if end > len(input) {
		s.at = -1
		return NoPosition
	}
	if s.at >= 0 && s.at+1 == pos {
		s.hash = (s.hash-uint64(input[pos-1])*s.firstWeight)*wideMixer + uint64(input[end-1])
	} else {
		s.hash = 0
		for _, b := range input[pos:end] {
			s.hash = s.hash*wideMixer + uint64(b)
		}
	}
	s.at = pos
	at := s.slot(s.hash)
	older := resolve(pos, s.table[at])
	s.table[at] = uint32(pos)
	return older
}

// DistancesAhead gives the distances back to the newest copies of the
// stretches that start after pos, which was inserted last. ahead[0] is for the
// next position. A distance is NoPosition where there is no copy.
func (s *Stretches) DistancesAhead(input []byte, pos int, ahead []int) {
	fill(ahead, NoPosition)
	if s.at != pos {
		return
	}
	hash := s.hash
	for i := range ahead {
		start := pos + 1 + i
		if start+s.span > len(input) {
			return
		}
		hash = (hash-uint64(input[start-1])*s.firstWeight)*wideMixer + uint64(input[start+s.span-1])
		if older := resolve(pos, s.table[s.slot(hash)]); older < pos {
			ahead[i] = start - older
		}
	}
}

// Rebase counts the positions from base, as Rebase of Tree does.
func (s *Stretches) Rebase(base, newest int) {
	if base == 0 {
		return
	}
	for i, link := range s.table {
		if at := resolve(newest, link); at == NoPosition || at < base {
			s.table[i] = noLink
		} else {
			s.table[i] = uint32(at - base)
		}
	}
	if s.at >= 0 {
		s.at -= base
	}
}

// Serves tells whether an index for a window has as many slots as s.
func (s *Stretches) Serves(window int) bool {
	return len(s.table) == stretchSlots(window)
}

// stretchSlots gives the slots of the index of a window.
func stretchSlots(window int) int {
	return ceilPower(min(max(window/16, 1<<12), 1<<18))
}
