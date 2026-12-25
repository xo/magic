package pack

import (
	"slices"

	"github.com/xo/magic/compress/rar/internal/match"
	"github.com/xo/magic/compress/rar/internal/ppmd"
)

// State is what a reader of a solid archive of RAR 2.0 to 4.x holds after a
// member. The next member can go on from it.
type State struct {
	// History is the end of the data as the reader keeps it, which is before
	// the filters.
	History []byte
	// Lengths are the code lengths of the last block. An audio block of RAR 2.0
	// has only those of the channel that comes next.
	Lengths []byte
	// Open tells that the reader is still in that block. Without it, the next
	// member starts with the head of a block.
	Open bool
	// Model is the PPMd model, or nil, and Escape is its escape byte. The packer
	// takes the model over.
	Model  *ppmd.Model
	Escape byte
}

const (
	blockEnd20  = 269 // The symbols that end a block.
	audioEnd20  = 256
	audioSize20 = 257
	blockEnd29  = 256
)

// GoOn makes the members of a solid archive go on from the state after a member
// that was packed before. It gives false if they cannot, and then they start a
// new stream. Call it before Pack.
func (p *Packer) GoOn(s State) bool {
	o := &p.opts
	if !o.Solid || o.Level == 0 || o.Format < RAR20 || len(s.History) == 0 {
		return false
	}
	if o.Format.is29() && o.Search == SearchNamed && o.Method == MethodPPMd {
		return false // Every member has a model of its own.
	}
	_, end := s.end(o.Format)
	if !o.Format.is29() {
		// This format has no head at the start of a member that goes on.
		_, whole := s.table20()
		end = s.Open && (end || whole)
	}
	if !end && (s.Open || !o.Format.is29()) {
		return false
	}
	p.state = &s
	return true
}

// end gives the code that ends the open block, or false if the block has none.
func (s *State) end(f Format) (match.Code, bool) {
	at, size := blockEnd29, mainCount29
	switch {
	case f.is29():
	case len(s.Lengths) == audioSize20:
		at, size = audioEnd20, audioSize20
	default:
		at, size = blockEnd20, mainCount20
	}
	if len(s.Lengths) < size || s.Lengths[at] == 0 {
		return match.Code{}, false
	}
	return match.Codes(nil, s.Lengths[:size])[at], true
}

// table20 gives the table of the open block of RAR 2.0, or false if it cannot
// code every member. A table for that needs no symbol for the end of a block.
func (s *State) table20() (*table20, bool) {
	t := new(table20)
	if len(s.Lengths) != len(t) {
		return nil, false
	}
	copy(t[:], s.Lengths)
	for i, n := range t {
		if n == 0 && i != blockEnd20 {
			return nil, false
		}
	}
	return t, true
}

// firstChain makes the encoder for the first member of a solid archive.
func (p *Packer) firstChain(models []model29) *chain {
	c, s := p.newChain(models), p.state
	if s == nil {
		return c
	}
	c.running = true
	reach := int(p.opts.Dict)
	history := slices.Clone(s.History[max(len(s.History)-reach, 0):])
	if e := c.rar20; e != nil {
		e.history = history
		if t, ok := s.table20(); ok {
			e.table = t
		} else if end, ok := s.end(p.opts.Format); ok {
			e.lead = &end
		}
		return c
	}
	e := c.rar29
	e.history = history
	copy(e.levels[:], s.Lengths)
	if s.Model != nil {
		if order, ok := s.Model.Order(); ok {
			e.ppmd, e.size = s.Model, model29{order: order, escape: s.Escape}
		}
	}
	if end, ok := s.end(p.opts.Format); ok && s.Open {
		// The bit after the code says that another block of the member follows,
		// at the next whole byte.
		w := match.NewBitWriter(nil)
		w.WriteCode(end)
		w.WriteBit(true)
		e.lead = w.Finish()
	}
	return c
}

// leading puts the lead of a chain before the first bytes of a member.
func leading(c *chain, out packedFunc) packedFunc {
	if c == nil || len(c.rar29.lead) == 0 {
		return out
	}
	lead := c.rar29.lead
	return func(packed []byte, coded int64) (bool, error) {
		if lead != nil {
			packed, lead, c.rar29.lead = slices.Concat(lead, packed), nil, nil
		}
		return out(packed, coded)
	}
}
