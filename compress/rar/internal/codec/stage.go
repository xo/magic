// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates the filters of members in src/codec/rar50.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package codec

// The kinds of filter of RAR 5.
const (
	filterDelta = iota
	filterE8
	filterE8E9
	filterARM
)

// The limits of the filters of a member that is too large to hold. They are
// the limits of unrar.
const (
	maxFilterSize = 4 << 20
	maxFilters    = 8192
)

// errFilterOrder reports a filter that needs the whole output of a member
// that is too large to hold.
var errFilterOrder = corrupt("a filter of a large member is too long, or not in order")

// filter is a change to n bytes of output from the position start.
type filter struct {
	start, n int64
	kind     int
	channels int
}

// stage passes decoded bytes on, and undoes the filters of a member on their
// way. A filter always covers bytes that come after its record, so only the
// bytes from the first filter that waits are held.
//
// The slices of ready hold until the next call of recycle.
type stage struct {
	ready   [][]byte
	pos     int64 // The position of the next byte that arrives.
	filters []filter
	held    []byte // The bytes before pos that a filter waits for.
	spent   int    // The bytes at the front of held that ready took.
	scratch []byte

	large bool // Refuse a filter that rars refuses in a large member.
	last  int64
	// unordered is set while a filter starts before an earlier one ends. All
	// output then waits until every filter was undone.
	unordered bool
}

// reset starts a member.
func (s *stage) reset(large bool) {
	*s = stage{
		ready: s.ready[:0], filters: s.filters[:0], held: s.held[:0],
		scratch: s.scratch, large: large,
	}
}

// add takes a filter whose bytes did not arrive yet.
func (s *stage) add(f filter) error {
	if s.large && (f.start < s.last || f.n > maxFilterSize || len(s.filters) >= maxFilters) {
		return errFilterOrder
	}
	if f.start < s.last {
		s.unordered = true
	}
	s.last = max(s.last, f.start+f.n)
	s.filters = append(s.filters, f)
	return nil
}

// recycle ends the use of the slices of ready.
func (s *stage) recycle() {
	s.ready = s.ready[:0]
	if s.spent > 0 {
		s.held = s.held[:copy(s.held, s.held[s.spent:])]
		s.spent = 0
	}
}

// write takes the next bytes of output. They must hold until recycle.
func (s *stage) write(p []byte) {
	if len(s.held) == s.spent && !s.unordered {
		direct := int64(len(p))
		if len(s.filters) > 0 {
			direct = min(direct, s.filters[0].start-s.pos)
		}
		if direct > 0 {
			s.ready = append(s.ready, p[:direct])
			s.pos += direct
			p = p[direct:]
		}
	}
	if len(p) > 0 {
		s.held = append(s.held, p...)
		s.pos += int64(len(p))
	}
}

// release undoes each filter whose bytes arrived, in the order of the stream,
// and passes on the bytes that no filter waits for.
func (s *stage) release() {
	base := s.pos - int64(len(s.held))
	done := 0
	for _, f := range s.filters {
		if f.start+f.n > s.pos {
			break
		}
		if f.n > 0 {
			s.apply(f, s.held[f.start-base:f.start-base+f.n])
		}
		done++
	}
	s.filters = s.filters[:copy(s.filters, s.filters[done:])]
	to := s.pos
	switch {
	case len(s.filters) == 0:
		s.unordered = false
	case s.unordered:
		return
	default:
		to = min(to, s.filters[0].start)
	}
	if n := int(to - base); n > s.spent {
		s.ready = append(s.ready, s.held[s.spent:n])
		s.spent = n
	}
}

// apply undoes one filter on its bytes.
func (s *stage) apply(f filter, data []byte) {
	switch f.kind {
	case filterDelta:
		s.scratch = append(s.scratch[:0], data...)
		decodeDelta(data, s.scratch, f.channels)
	case filterE8, filterE8E9:
		decodeX86(data, uint32(f.start), f.kind == filterE8E9, true)
	case filterARM:
		decodeARM(data, uint32(f.start))
	}
}
