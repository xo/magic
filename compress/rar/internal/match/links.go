// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/chain_links.rs and packed_chain.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package match

import (
	"encoding/binary"
	"math"
)

// linkBits is the number of bits of the hash of Links.
const linkBits = 17

// Links holds the chains of hashes of a range, which it links before a parse
// starts. It is only read after that, so the blocks of a range share it.
type Links struct {
	// back is how far before each position the one before it in its chain
	// is, or 0 at the end of the chain.
	back   []uint32
	origin int
}

// NewLinks links the positions of input from start to end. It uses the memory
// of old if old is not nil.
func NewLinks(input []byte, start, end int, old *Links) *Links {
	l := old
	if l == nil {
		l = &Links{}
	}
	n := end - start
	if cap(l.back) < n {
		l.back = make([]uint32, n)
	}
	l.back, l.origin = l.back[:n], start
	window := input[start:end]
	if int64(n) < math.MaxUint32 {
		link[uint32](window, l.back)
	} else {
		link[int](window, l.back)
	}
	return l
}

func link[T uint32 | int](window []byte, back []uint32) {
	// last holds the newest position of each hash, counted from one.
	last := make([]T, 1<<linkBits)
	hashed := max(len(window)-3, 0)
	for i := range back[:hashed] {
		h := Mix(binary.LittleEndian.Uint32(window[i:]), linkBits)
		here := T(i + 1)
		before := last[h]
		last[h] = here
		d := here - before
		if before == 0 || uint64(d) > math.MaxUint32 {
			d = 0
		}
		back[i] = uint32(d)
	}
	clear(back[hashed:])
}

// Back gives how far before pos the next older position of its chain is, or 0
// at the end of the chain.
func (l *Links) Back(pos int) int {
	return int(l.back[pos-l.origin])
}

// Improving appends to out each match at pos that is longer than the ones
// before it, from the nearest to the farthest candidate. It looks at no more
// than cut candidates, and ends at a match of nice bytes. limit is at least 4,
// and input holds that many bytes at pos.
func (l *Links) Improving(input []byte, pos, limit, maxDistance, cut, nice int, out []Run) []Run {
	nice = min(nice, limit)
	cur := input[pos : pos+limit]
	prefix := binary.LittleEndian.Uint32(cur)
	floor := max(pos-maxDistance, l.origin)
	back := l.back
	at := pos - l.origin
	floor -= l.origin
	base := input[l.origin:]
	longest := 0
	// A longer match has the byte after the longest one so far, and those
	// before it. The four bytes that end there are compared first. Matches
	// of fewer than 4 bytes are not kept, so the first test takes them all.
	probe, wanted := 0, prefix
	for ; cut > 0; cut-- {
		d := int(back[at])
		if d == 0 || at-d < floor {
			break
		}
		at -= d
		if binary.LittleEndian.Uint32(base[at+probe:]) != wanted {
			continue
		}
		n := Length(input, pos, pos-l.origin-at, limit)
		if n <= longest || n < 4 {
			continue
		}
		out = append(out, Run{Length: uint32(n), Distance: uint32(pos - l.origin - at)})
		longest = n
		if n >= nice {
			break
		}
		probe = n - 3
		wanted = binary.LittleEndian.Uint32(cur[probe:])
	}
	return out
}
