// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the PPMd part of src/codec/rar29/encoder.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: the search for matches has no batches, which change nothing.

package pack

import (
	"bytes"
	"io"

	"github.com/xo/magic/compress/rar/internal/gang"
	"github.com/xo/magic/compress/rar/internal/match"
	"github.com/xo/magic/compress/rar/internal/ppmd"
)

const (
	// escape29 is the escape byte of a new model.
	escape29 = 2
	// The matches that a PPMd block can hold.
	minPPMdMatch  = 32
	maxPPMdMatch  = 255
	maxPPMdRepeat = 259
	// ppmdCandidates is how many candidates a search looks at.
	ppmdCandidates = 256
	// ppmdSegment is the least that is read of a member at once, and
	// ppmdAhead is how much more, for the matches at its end.
	ppmdSegment = 256 << 10
	ppmdAhead   = 1024
	// contextBreak29 is what a match costs besides its own bits, since the
	// model does not see its bytes.
	contextBreak29 = 64
	// rejectedRest29 is how many bytes no match is looked for after one that
	// did not pay.
	rejectedRest29 = 8
	// eitherWay29 is how much of a member tells whether matches pay.
	eitherWay29 = 1 << 20
)

// model29 is the size of a PPMd model, and its escape byte.
type model29 struct {
	order, memoryMB int
	escape          byte
}

// modelsForLevel29 gives the models that a level tries.
func modelsForLevel29(level int) []model29 {
	models := []model29{{8, 25, escape29}, {16, 64, escape29}, {25, 128, escape29}}
	switch level {
	case 4:
		return models[:2]
	case 5:
		return models
	}
	return models[:1]
}

func (m model29) orderBits() byte {
	if m.order <= 16 {
		return byte(m.order - 1)
	}
	return byte((m.order-16)/3 + 15)
}

// costs29 is a moving mean of what each kind of token costs.
type costs29 struct {
	literal, match, repeat float64
}

// hybrid29 is the state of a PPMd block between two segments.
type hybrid29 struct {
	costs costs29
	// searchFrom is the position from which matches are looked for again.
	searchFrom int
}

func newHybrid29() *hybrid29 {
	return &hybrid29{costs: costs29{literal: 4, match: 60, repeat: 24}}
}

// pays tells whether a match of a cost is better than literals.
func (h *hybrid29) pays(length int, cost float64) bool {
	return float64(float64(length)*h.costs.literal) > cost+contextBreak29
}

func mean29(slot *float64, sample, weight float64) {
	*slot += float64(weight * (sample - *slot))
}

// search29 finds the matches of PPMd blocks.
type search29 struct {
	input       []byte
	maxDistance int
	finder      *match.Finder
	filled      int
}

func newSearch29(input []byte, maxDistance, reach int) *search29 {
	return &search29{input: input, maxDistance: maxDistance, finder: match.NewFinderForReach(32, reach+1, reach)}
}

// best gives the longest match at pos, the nearest of its length, or a length
// of 0.
func (s *search29) best(pos int) (length, offset int) {
	maxOffset := min(pos, maxHistory29, s.maxDistance)
	limit := min(len(s.input)-pos, maxPPMdMatch)
	if maxOffset < 2 || limit < minPPMdMatch {
		return 0, 0
	}
	for ; s.filled < pos; s.filled++ {
		s.finder.Insert(s.input, s.filled)
	}
	c := s.finder.First(s.input, pos)
	// A PPMd match cannot have the offset 1.
	for c != match.NoPosition && pos-c < 2 {
		c = s.finder.Previous(c)
	}
	probe := minPPMdMatch - 1
	for left := ppmdCandidates; c != match.NoPosition && left != 0; left-- {
		at := pos - c
		if at > maxOffset {
			break
		}
		if s.input[c+probe] == s.input[pos+probe] {
			n := match.Length(s.input, pos, at, limit)
			if n >= minPPMdMatch && n > length {
				length, offset, probe = n, at, n
				if n == limit {
					break
				}
			}
		}
		c = s.finder.Previous(c)
	}
	return length, offset
}

// repeatLength29 gives how often the byte before pos comes again, or 0 if that
// is too short for a token.
func repeatLength29(input []byte, pos int) int {
	if pos == 0 || input[pos] != input[pos-1] {
		return 0
	}
	n := 1
	for pos+n < len(input) && n < maxPPMdRepeat && input[pos+n] == input[pos] {
		n++
	}
	if n < 4 {
		return 0
	}
	return n
}

// filters29 is the filters of a member that PPMd codes.
type filters29 struct {
	pieces  pieces29
	records []record29
	decl    declared29
}

func newFilters29(f Filter, size int64) (*filters29, error) {
	pieces, err := newPieces29(filterRange{f, 0, size})
	return &filters29{pieces: pieces}, err
}

// readEnd moves the end of a read to the end of the piece that it cuts.
func (f *filters29) readEnd(end int64) int64 {
	pieces := f.pieces
	for r, ok := pieces.peek(); ok; r, ok = pieces.peek() {
		if r.end > end {
			if r.start < end {
				return r.end
			}
			break
		}
		pieces.next = r.end
	}
	return end
}

// apply filters each whole piece in the window.
func (f *filters29) apply(window []byte, origin int64) error {
	for {
		r, ok := f.pieces.peek()
		if !ok || r.end > origin+int64(len(window)) {
			return nil
		}
		f.pieces.next = r.end
		records, err := applyFilters(window, origin, []filterRange{r})
		if err != nil {
			return err
		}
		f.records = append(f.records, records...)
	}
}

// declare writes the filters that start in the next length bytes.
func (f *filters29) declare(e *ppmd.Encoder, pos int64, length int) error {
	for len(f.records) != 0 && f.records[0].start < pos+int64(length) {
		b, err := f.decl.encode(&f.records[0], pos, 1<<62)
		if err != nil {
			return err
		}
		if err := e.EncodeFilter(b); err != nil {
			return err
		}
		f.records = f.records[1:]
	}
	return nil
}

// ppmdJob is what codes a member with PPMd.
type ppmdJob struct {
	r    io.Reader
	size int64
	// matches allows matches, up to maxDistance back.
	matches     bool
	maxDistance int
	filter      *filters29
	// model goes on with the model of an earlier member. If it is nil, a new
	// one has the size.
	model *ppmd.Model
	of    model29
	// coded gets the bytes as they are coded, after the filter.
	coded func([]byte)
	// hold keeps the packed bytes until the end. That is not only for speed:
	// SpentBits rounds by the bytes that the encoder holds, as in rars, where
	// a member in memory is coded in one go.
	hold bool
}

// encodeBytes codes a member that is in memory.
func (j *ppmdJob) encodeBytes(data []byte, out packedFunc) (*ppmd.Model, error) {
	j.r = bytes.NewReader(data)
	return j.encode(out)
}

// encode codes the member. It gives the model, or nil if out stopped it.
func (j *ppmdJob) encode(out packedFunc) (*ppmd.Model, error) {
	var e *ppmd.Encoder
	head := []byte{0x80 | j.of.orderBits()}
	if j.model != nil {
		e = ppmd.ContinueEncoder(j.model, j.of.escape)
	} else {
		var err error
		if e, err = ppmd.NewEncoder(j.of.order, j.of.escape, j.of.memoryMB); err != nil {
			return nil, err
		}
		head = []byte{head[0] | 0x20, byte(j.of.memoryMB - 1)}
	}
	if goesOn, err := out(head, 0); err != nil || !goesOn {
		return nil, err
	}
	reach, ahead := 0, 0
	if j.matches {
		reach = int(min(j.size, int64(j.maxDistance), maxHistory29))
		ahead = ppmdAhead
	}
	state := newHybrid29()
	var window []byte
	origin := int64(0)
	for pos := int64(0); pos < j.size; {
		drop := int(max(pos-int64(reach), 0) - origin)
		window = window[:copy(window, window[drop:])]
		state.searchFrom = max(state.searchFrom-drop, 0)
		origin += int64(drop)
		end := min(pos+int64(max(reach*4, ppmdSegment)), j.size)
		want := min(end+int64(ahead), j.size)
		if j.filter != nil {
			want = j.filter.readEnd(want)
		}
		have := len(window)
		window = grow(window, max(int(want-origin)-have, 0))
		if _, err := io.ReadFull(j.r, window[have:]); err != nil {
			return nil, sourceError(err)
		}
		if j.filter != nil {
			if err := j.filter.apply(window, origin); err != nil {
				return nil, err
			}
		}
		if j.coded != nil {
			j.coded(window[have:])
		}
		at, err := j.span(e, state, window, int(pos-origin), int(end-origin), origin, reach)
		if err != nil {
			return nil, err
		}
		pos = origin + int64(at)
		if j.hold {
			continue
		}
		if goesOn, err := out(e.TakeOutput(), pos); err != nil || !goesOn {
			return nil, err
		}
	}
	rest, model, err := e.Finish()
	if err != nil {
		return nil, err
	}
	if goesOn, err := out(rest, j.size); err != nil || !goesOn {
		return nil, err
	}
	return model, nil
}

// span codes the bytes of the window from pos to end, and gives where the last
// token ends, which can be after end.
func (j *ppmdJob) span(e *ppmd.Encoder, h *hybrid29, window []byte, pos, end int, origin int64, reach int) (int, error) {
	if !j.matches {
		for ; pos < end; pos++ {
			if j.filter != nil {
				if err := j.filter.declare(e, origin+int64(pos), 1); err != nil {
					return 0, err
				}
			}
			if err := e.EncodeLiteral(window[pos]); err != nil {
				return 0, err
			}
		}
		return pos, nil
	}
	search := newSearch29(window, j.maxDistance, reach)
	for pos < end {
		length, offset := repeatLength29(window, pos), 1
		if length != 0 && !h.pays(length, h.costs.repeat) {
			length = 0
		}
		if length == 0 && pos >= h.searchFrom {
			if length, offset = search.best(pos); length != 0 && !h.pays(length, h.costs.match) {
				length = 0
				h.searchFrom = pos + rejectedRest29
			}
		}
		if j.filter != nil {
			if err := j.filter.declare(e, origin+int64(pos), max(length, 1)); err != nil {
				return 0, err
			}
		}
		before := e.SpentBits()
		var err error
		switch {
		case length == 0:
			err = e.EncodeLiteral(window[pos])
			mean29(&h.costs.literal, e.SpentBits()-before, 1.0/32)
			pos++
		case offset == 1:
			err = e.EncodeRepeatOffsetOne(length)
			mean29(&h.costs.repeat, e.SpentBits()-before, 1.0/8)
			pos += length
		default:
			err = e.EncodeMatch(offset, length)
			mean29(&h.costs.match, e.SpentBits()-before, 1.0/8)
			pos += length
		}
		if err != nil {
			return 0, err
		}
	}
	return pos, nil
}

// collect gives a packedFunc that appends to b.
func collect(b *[]byte) packedFunc {
	return func(packed []byte, _ int64) (bool, error) {
		*b = append(*b, packed...)
		return true, nil
	}
}

// packPPMd codes bytes as one PPMd block. It takes over model.
func packPPMd(input []byte, matches bool, maxDistance int, model *ppmd.Model, size model29) ([]byte, *ppmd.Model, error) {
	var out []byte
	j := &ppmdJob{
		r: bytes.NewReader(input), size: int64(len(input)),
		matches: matches, maxDistance: maxDistance, model: model, of: size, hold: true,
	}
	m, err := j.encode(collect(&out))
	return out, m, err
}

// packPPMdEitherWay codes bytes with matches or without, whichever is shorter.
// A long input is only sampled. It does not change model.
func packPPMdEitherWay(g *gang.Gang, input []byte, maxDistance int, model *ppmd.Model, size model29) ([]byte, *ppmd.Model, error) {
	sample := input
	if len(input) > 2*eitherWay29 {
		sample = input[:eitherWay29]
	}
	clone := func() *ppmd.Model {
		if model == nil {
			return nil
		}
		return model.Clone()
	}
	type coded struct {
		packed  []byte
		model   *ppmd.Model
		matches bool
	}
	best, err := try(g, 2, func(i int) (c coded, n int, err error) {
		c.matches = i == 0
		c.packed, c.model, err = packPPMd(sample, c.matches, maxDistance, clone(), size)
		return c, len(c.packed), err
	})
	if err != nil {
		return nil, nil, err
	}
	if len(sample) != len(input) {
		return packPPMd(input, best.matches, maxDistance, clone(), size)
	}
	return best.packed, best.model, nil
}

// packPPMd codes a member with the model of the chain. The first member that
// uses PPMd tries each model and keeps the best one.
func (e *encoder29) packPPMd(input []byte, eitherWay bool) ([]byte, *ppmd.Model, model29, error) {
	code := func(size model29) ([]byte, *ppmd.Model, error) {
		if eitherWay {
			return packPPMdEitherWay(e.gang, input, e.parser.opts.maxDistance, e.ppmd, size)
		}
		return packPPMd(input, true, e.parser.opts.maxDistance, e.ppmd, size)
	}
	if e.ppmd != nil {
		b, m, err := code(e.size)
		return b, m, e.size, err
	}
	type coded struct {
		packed []byte
		model  *ppmd.Model
		size   model29
	}
	best, err := try(e.gang, len(e.models), func(i int) (coded, int, error) {
		b, m, err := code(e.models[i])
		return coded{b, m, e.models[i]}, len(b), err
	})
	return best.packed, best.model, best.size, err
}

// engine29 is what codes a member.
type engine29 uint8

const (
	engineLZ engine29 = iota
	enginePPMd
	// engineSmaller takes the smaller one of both.
	engineSmaller
)

// pack codes a member in memory. Each of candidates is a choice of filters for
// the matches, and the smallest result wins. No candidates is one without
// filters.
func (e *encoder29) pack(input []byte, engine engine29, candidates [][]filterRange) ([]byte, error) {
	if engine == enginePPMd {
		packed, model, size, err := e.packPPMd(input, false)
		if err != nil {
			return nil, err
		}
		e.ppmd, e.size = model, size
		e.remember(input)
		return packed, nil
	}

	if len(candidates) == 0 {
		candidates = [][]filterRange{nil}
	}
	type coded struct {
		packed []byte
		data   []byte
		levels table29
		// These are for the trial of PPMd.
		ppmd  bool
		model *ppmd.Model
		size  model29
	}
	trials := len(candidates)
	if engine == engineSmaller {
		trials++
	}
	best, err := try(e.gang, trials, func(i int) (c coded, n int, err error) {
		if c.ppmd = i == len(candidates); c.ppmd {
			c.packed, c.model, c.size, err = e.packPPMd(input, true)
			return c, len(c.packed), err
		}
		h := e
		if e.gang != nil {
			// Another trial can use the parser of e.
			h = newEncoder29(e.parser.opts, nil)
			h.history, h.levels = e.history, e.levels
		}
		c.packed, c.data, c.levels, err = h.tryLZ(input, 0, candidates[i])
		return c, len(c.packed), err
	})
	if err != nil {
		return nil, err
	}
	if best.ppmd {
		e.ppmd, e.size = best.model, best.size
		e.remember(input)
		return best.packed, nil
	}
	e.levels = best.levels
	e.remember(best.data)
	return best.packed, nil
}

// tryLZ codes a member as matches and leaves the state of the chain as it is.
// The input is what starts at offset, from where the filters count too. It
// also gives the bytes after the filters, and the last table.
func (e *encoder29) tryLZ(input []byte, offset int64, filters []filterRange) (packed, coded []byte, levels table29, err error) {
	in := &input29{size: int64(len(input))}
	coded = input
	blockSize := int64(block29)
	if len(filters) != 0 {
		var split []filterRange
		for _, f := range filters {
			if split, err = splitFilter(split, f); err != nil {
				return nil, nil, levels, err
			}
		}
		coded = bytes.Clone(input)
		if in.records, err = applyFilters(coded, offset, split); err != nil {
			return nil, nil, levels, err
		}
		for i := range in.records {
			in.records[i].start -= offset
		}
		blockSize = min(blockSize, int64(max(e.parser.opts.maxDistance, 1)))
	}
	in.r = bytes.NewReader(coded)
	in.window = append(make([]byte, 0, len(e.history)+min(len(input), block29)), e.history...)
	levels = e.levels
	packed = make([]byte, 0, len(input)/2)
	_, err = e.parser.blocks(in, blockSize, &levels, collect(&packed))
	return packed, coded, levels, err
}
