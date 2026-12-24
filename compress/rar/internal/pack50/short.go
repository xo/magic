// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar50/encoder/short_matches.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"encoding/binary"
	"math/bits"

	"github.com/xo/magic/compress/rar/internal/match"
)

// twoReach and threeReach are how far back a match of two bytes and one of
// three bytes can be, because of the bonus of the length.
const (
	twoReach   = 0x100
	threeReach = 0x2000
)

// nearTwo and nearThree are how far back the parses that do not price their
// matches take a match of two bytes and one of three bytes.
const (
	nearTwo   = 32
	nearThree = 512
)

// shortBlock is the size of the smallest block where such a parse takes these
// matches. In a smaller block their codes can cost more than they save.
const shortBlock = 16 << 10

const (
	twoBits   = 12
	threeBits = 14
)

// shorts tells where a parse last met each two and each three bytes. An entry
// is the low 16 bits of a position, and entries share slots, so the bytes must
// be compared.
type shorts struct {
	twos   [1 << twoBits]uint16
	threes [1 << threeBits]uint16
	// base is the first position that was put in. It counts as threeReach+1,
	// so that an empty entry is out of reach.
	base int
	// next is the first position that was not put in.
	next int
}

// reset makes s hold what a block that starts at start can reach.
func (s *shorts) reset(input []byte, start int) {
	clear(s.twos[:])
	clear(s.threes[:])
	s.base = max(start-threeReach, 0)
	s.next = s.base
	s.catchUp(input, start)
}

// catchUp puts in the positions before pos that the parse stepped over.
func (s *shorts) catchUp(input []byte, pos int) {
	for s.next < pos {
		if s.next+4 > len(input) {
			s.next = pos
			return
		}
		s.swap(s.next, binary.LittleEndian.Uint32(input[s.next:]))
	}
}

// swap puts pos in, and gives how far back the entries are that it replaces.
func (s *shorts) swap(pos int, word uint32) (two, three int) {
	s.next = pos + 1
	stamp := uint16(pos - s.base + threeReach + 1)
	a := &s.twos[match.Mix(word&0xffff, twoBits)&(1<<twoBits-1)]
	b := &s.threes[match.Mix(word&0xffffff, threeBits)&(1<<threeBits-1)]
	two, three = int(stamp-*a), int(stamp-*b)
	*a, *b = stamp, stamp
	return two, three
}

// at gives the distances of a match of two bytes and one of three bytes at
// pos, or 0 for none. word is the four bytes at pos. No distance is above most.
// The positions must come in order.
func (s *shorts) at(input []byte, pos int, word uint32, most int) (two, three int) {
	if s.next < pos {
		s.catchUp(input, pos)
	}
	two, three = s.swap(pos, word)
	if two == 0 || two > min(twoReach, most) ||
		(binary.LittleEndian.Uint32(input[pos-two:])^word)&0xffff != 0 {
		two = 0
	}
	if three == 0 || three > min(threeReach, most) ||
		(binary.LittleEndian.Uint32(input[pos-three:])^word)&0xffffff != 0 {
		three = 0
	}
	return two, three
}

// near gives a match at pos that is near enough to take without its price. Its
// length is 0 if there is none. input must hold four bytes at pos.
func (s *shorts) near(input []byte, pos, most int) (length, dist int) {
	two, three := s.at(input, pos, binary.LittleEndian.Uint32(input[pos:]), most)
	if three != 0 && three <= nearThree {
		return 3, three
	}
	if two != 0 && two <= nearTwo {
		return 2, two
	}
	return 0, 0
}

// longestRepeat gives the longest match at pos of the remembered distances,
// however short, and the first distance that has it. ok is false if no distance
// is usable. room is at least 4.
func longestRepeat(input []byte, pos int, r *recent, maxDist, room int) (length, dist int, ok bool) {
	here := binary.LittleEndian.Uint32(input[pos:])
	for _, v := range r.reps {
		d := int(v)
		if d == 0 || d > maxDist {
			continue
		}
		n := 4
		if x := binary.LittleEndian.Uint32(input[pos-d:]) ^ here; x != 0 {
			n = bits.TrailingZeros32(x) / 8
		} else {
			n += match.Length(input, pos+4, d, room-4)
		}
		if !ok || n > length {
			length, dist, ok = n, d, true
		}
	}
	return length, dist, ok
}
