package recovery

import (
	"io"
)

// lost is the place of a piece that is not there.
const lost = -1

// Pieces says where the protected bytes of a recovery record are. RAR cuts them
// into pieces of one size: the data shards of RAR 5, and the sectors of RAR 2.0
// to 4.x. It reads the protected bytes. In place of a piece that is not there, it
// gives the damaged bytes.
type Pieces struct {
	// Size is the number of protected bytes.
	Size int64
	// Damaged is the pieces that are not in their place, or not good.
	Damaged int64
	// Moved is the damaged pieces that are whole in another place.
	Moved int64
	// Solved is the pieces that Solve made.
	Solved int64

	archive           io.ReaderAt
	total, base, unit int64
	// at holds the offset of each piece in the archive. If the piece is not
	// there, it holds lost, or the offset of its damaged bytes in the form that
	// guess gives.
	at []int64
	// slots holds the place in made of a piece that was solved.
	slots map[int64]int64
	made  Storage
}

// Missing gives the number of pieces that are not there.
func (s *Pieces) Missing() int64 { return s.Damaged - s.Moved - s.Solved }

// Start gives the offset of the first piece, or -1 if it is not there.
func (s *Pieces) Start() int64 { return s.at[0] }

// Origin gives the offset where the first protected byte would be, going by the
// first piece that is there. It gives -1 if none is there.
func (s *Pieces) Origin() int64 {
	for i, at := range s.at {
		if at >= 0 && int64(i)*s.unit < s.Size {
			return at - int64(i)*s.unit
		}
	}
	return lost
}

// End gives the offset after the last protected byte, going by the last piece
// that is there.
func (s *Pieces) End() int64 {
	for i := len(s.at) - 1; i >= 0; i-- {
		if s.at[i] >= 0 {
			return s.at[i] + s.Size - int64(i)*s.unit
		}
	}
	return s.base + s.Size
}

// place says that a damaged piece is at an offset.
func (s *Pieces) place(i, at int64) {
	if s.at[i] == lost {
		s.at[i] = at
		s.Moved++
	}
}

// guess says where the bytes of each piece that is not there are, if pieces next
// to it moved.
func (s *Pieces) guess() {
	shift := func(i, from int) {
		if s.at[i] == lost && s.at[from] != lost {
			at := s.at[from]
			if at < 0 {
				at = hidden(at)
			}
			if at += int64(i-from) * s.unit; at >= 0 {
				s.at[i] = hidden(at)
			}
		}
	}
	for i := 1; i < len(s.at); i++ {
		shift(i, i-1)
	}
	for i := len(s.at) - 2; i >= 0; i-- {
		shift(i, i+1)
	}
}

// hidden turns the offset of a damaged piece into a number below lost, and back.
func hidden(at int64) int64 { return lost - 1 - at }

// raw gives the offset of the bytes of a piece, damaged or not.
func (s *Pieces) raw(i int64) int64 {
	switch at := s.at[i]; {
	case at >= 0:
		return at
	case at < lost:
		return hidden(at)
	}
	return s.base + i*s.unit
}

// ReadAt reads the protected bytes.
func (s *Pieces) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= s.Size {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && off < s.Size {
		i, within := off/s.unit, off%s.unit
		b := p[n:]
		b = b[:min(int64(len(b)), s.unit-within, s.Size-off)]
		var err error
		slot, made := s.slots[i]
		switch at := s.at[i]; {
		case at >= 0:
			err = readAt(s.archive, b, at+within)
		case made:
			err = readAt(s.made, b, slot+within)
		default:
			// The damaged bytes are better than none.
			clear(b)
			if start := s.raw(i) + within; start < s.total {
				err = readAt(s.archive, b[:min(int64(len(b)), s.total-start)], start)
			}
		}
		if err != nil {
			return n, err
		}
		n += len(b)
		off += int64(len(b))
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
