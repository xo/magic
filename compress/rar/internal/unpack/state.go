package unpack

import "github.com/xo/magic/compress/rar/internal/ppmd"

// State is what a decoder holds after a member, and what the next member of a
// solid archive goes on from.
type State struct {
	// History is the end of the data, before the filters.
	History []byte
	// Lengths are the code lengths of the last block. After an audio block of RAR
	// 2.0 they are those of the channel that comes next.
	Lengths []byte
	// Open tells that the next member starts inside of that block, and not with a
	// head.
	Open bool
	// Model is a copy of the PPMd model, or nil. Escape is its escape byte.
	Model  *ppmd.Model
	Escape byte
}

// last gives a copy of the newest n bytes, or of all if they are fewer.
func (h *history) last(n int) []byte {
	return append([]byte(nil), h.buf[max(h.n-n, 0):h.n]...)
}

// State gives the state after a member that was read to its end, with up to n
// bytes of the data. It gives false if nothing can go on from it in a way that
// every reader knows.
func (d *Decoder20) State(n int) (State, bool) {
	if !d.inBlock || d.hist.restLen != 0 {
		return State{}, false
	}
	levels := d.tables.levels[:tableSize20]
	if d.audioBlock {
		levels = d.tables.levels[d.channel*audioSize20:][:audioSize20]
	}
	return State{History: d.hist.last(n), Lengths: append([]byte(nil), levels...), Open: true}, true
}

// State gives the state after a member, as Decoder20.State does.
func (d *Decoder29) State(n int) (State, bool) {
	// Some writers leave the marker out, and end a member with zeros. rar decodes
	// them into the history, so it holds more bytes than this decoder.
	marked := d.endMarker
	if d.ppmdBlock {
		marked = !d.inBlock
	}
	if !marked || d.hist.restLen != 0 {
		return State{}, false
	}
	s := State{
		History: d.hist.last(n), Lengths: append([]byte(nil), d.levels[:]...), Open: d.inBlock, Escape: d.escape,
	}
	if d.model != nil {
		if _, ok := d.model.Order(); ok {
			s.Model = d.model.Clone()
		}
	}
	return s, true
}
