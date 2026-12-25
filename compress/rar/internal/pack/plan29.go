// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the planning of RAR 2.9 in src/rar15_40/write.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: it reads a member through an io.ReaderAt.

package pack

import (
	"io"
	"slices"
)

// lz29 codes bytes alone as matches.
func lz29(data []byte, o options29, filters []filterRange) ([]byte, error) {
	packed, _, _, err := newEncoder29(o, nil).tryLZ(data, 0, filters)
	return packed, err
}

// triesPPMd tells whether text is worth a trial of PPMd.
func (p *Packer) triesPPMd() bool {
	return p.opts.Method == MethodAuto && (p.opts.Level < 0 || p.opts.Level >= 3)
}

// wholeRange gives the named filter on a member.
func (p *Packer) wholeRange(size int64) []filterRange {
	return []filterRange{{p.opts.Filter, 0, size}}
}

// codeWhole codes a member of RAR 2.9 to 4.x in memory. It gives nil if the
// archive must store the member, which ends the run of a chain.
func (p *Packer) codeWhole(src io.ReaderAt, size int64, c *chain) ([]byte, error) {
	data := make([]byte, size)
	if err := readAt(src, data, 0); err != nil {
		return nil, err
	}
	named := p.opts.Search == SearchNamed
	var packed []byte
	var err error
	switch {
	case c == nil && size == 0:
		return nil, nil
	case c == nil:
		packed, err = p.codeAlone(data)
	case named && p.opts.Method == MethodPPMd:
		// Every member has a model of its own. The header still has the solid
		// flag, which does no harm.
		if size == 0 {
			// rars does not reset the chain here.
			return nil, nil
		}
		packed, err = p.codeAlone(data)
	case named && size != 0:
		packed, err = c.rar29.pack(data, engineLZ, [][]filterRange{p.wholeRange(size)})
	default:
		packed, err = p.codeChained(data, c.rar29)
	}
	if err != nil {
		return nil, err
	}
	if c != nil && len(c.rar29.lead) != 0 {
		packed, c.rar29.lead = slices.Concat(c.rar29.lead, packed), nil
	}
	if int64(len(packed)) >= size && (c == nil || size >= minStore) {
		if c != nil {
			p.reset(c)
		}
		return nil, nil
	}
	if packed == nil {
		packed = []byte{}
	}
	return packed, nil
}

// codeChained codes a member of a solid archive.
func (p *Packer) codeChained(data []byte, e *encoder29) ([]byte, error) {
	engine := engineLZ
	switch {
	case p.opts.Method == MethodPPMd:
		return e.pack(data, enginePPMd, nil)
	case p.triesPPMd() && scoreText(data).readsAsText():
		engine = engineSmaller
	}
	var candidates [][]filterRange
	if p.opts.Search == SearchAuto && searchApplies(data) {
		s := &filterSearch29{effort: effortForLevel29(p.opts.Level)}
		found, err := s.finalists(data, p.options29())
		if err != nil {
			return nil, err
		}
		for _, specs := range found {
			candidates = append(candidates, s.ranges(specs, 0))
		}
	}
	return e.pack(data, engine, candidates)
}

// packPPMdAlone codes bytes with the best model, which can have a named
// filter.
func (p *Packer) packPPMdAlone(data []byte, filtered bool) ([]byte, error) {
	return try(p.opts.Gang, len(p.models), func(i int) ([]byte, int, error) {
		var out []byte
		j := &ppmdJob{
			size: int64(len(data)), matches: true, maxDistance: p.options29().maxDistance,
			of: p.models[i], hold: true,
		}
		if filtered {
			var err error
			if j.filter, err = newFilters29(p.opts.Filter, j.size); err != nil {
				return nil, 0, err
			}
		}
		_, err := j.encodeBytes(data, collect(&out))
		return out, len(out), err
	})
}

// codeAlone codes a member that is not empty without a chain.
func (p *Packer) codeAlone(data []byte) ([]byte, error) {
	o := p.options29()
	named := p.opts.Search == SearchNamed
	if p.opts.Method == MethodPPMd {
		return p.packPPMdAlone(data, named)
	}
	if p.opts.Search == SearchAuto {
		return p.codeSearched(data, o)
	}
	var filters []filterRange
	if named {
		filters = p.wholeRange(int64(len(data)))
	}
	best, err := lz29(data, o, filters)
	if err != nil || !p.triesPPMd() || !scoreText(data).readsAsText() {
		return best, err
	}
	packed, err := p.packPPMdAlone(data, false)
	if err == nil && len(packed) < len(best) {
		best = packed
	}
	return best, err
}

// codeSearched codes a member with the filters that a search finds, or with
// PPMd if it is text.
func (p *Packer) codeSearched(data []byte, o options29) ([]byte, error) {
	text := scoreText(data)
	lazy := o
	lazy.passes = 0
	if p.triesPPMd() && text.readsAsText() {
		_, packed, err := p.textTrial(data, lazy, p.models)
		return packed, err
	}
	effort := effortForLevel29(p.opts.Level)
	if text.declinesFilters() || !searchApplies(data) || effort.skips(data) {
		return lz29(data, o, nil)
	}
	if len(data) > searchPiece {
		filters, err := pieceFilters(p.opts.Gang, data, 0, o, effort)
		if err != nil {
			return nil, err
		}
		return lz29(data, o, filters)
	}
	s := newFilterSearch29(0, o, effort, newFarRepeats(data, len(data), o.maxDistance), 0)
	s.gang = p.opts.Gang
	found, measured, err := s.choose(data, lazy)
	if err != nil {
		return nil, err
	}
	parses := 2
	if o.passes == 0 {
		parses = 1
	}
	return try(p.opts.Gang, parses, func(i int) ([]byte, int, error) {
		packed, err := measured, error(nil)
		switch {
		case i == 1:
			packed, err = lz29(data, o, s.ranges(found, 0))
		case packed == nil:
			packed, err = s.encode(data, found, lazy)
		}
		return packed, len(packed), err
	})
}

// choice29 is the engine for a member that is coded as it is read.
type choice29 struct {
	ppmd bool
	// searches looks for filters for the matches.
	searches bool
	// matches allows matches in PPMd.
	matches bool
	size    model29
}

// textTrial codes text with both engines. It gives the best one and its bytes.
func (p *Packer) textTrial(data []byte, o options29, models []model29) (choice29, []byte, error) {
	exhaustive := p.opts.Level >= 5
	literals := exhaustive || len(data) <= literalTrial
	first := o
	if !exhaustive {
		first = screening(o)
	}
	// The first trial is the one of the matches. The others are choices of PPMd.
	choices := []choice29{{}}
	for _, size := range models {
		choices = append(choices, choice29{ppmd: true, matches: true, size: size})
		if literals {
			choices = append(choices, choice29{ppmd: true, size: size})
		}
	}
	var lz []byte
	type coded struct {
		choice29
		packed []byte
	}
	var found smallest[coded]
	err := p.opts.Gang.Each(len(choices), func(i int) (err error) {
		if i == 0 {
			lz, err = lz29(data, first, nil)
			return err
		}
		c := coded{choice29: choices[i]}
		maxDistance := 0
		if c.matches {
			maxDistance = o.maxDistance
		}
		if c.packed, _, err = packPPMd(data, c.matches, maxDistance, nil, c.size); err == nil {
			found.offer(i, len(c.packed), c)
		}
		return err
	})
	best, choice := found.best.packed, found.best.choice29
	if err != nil {
		return choice, nil, err
	}
	if !exhaustive {
		if int64(len(lz))*5 >= int64(len(best))*6 {
			return choice, best, nil
		}
		if lz, err = lz29(data, o, nil); err != nil {
			return choice, nil, err
		}
	}
	if len(lz) <= len(best) {
		return choice29{}, lz, nil
	}
	return choice, best, nil
}

// choose29 gives the engine of a member that is coded as it is read. models
// are the PPMd models that it can use.
func (p *Packer) choose29(src io.ReaderAt, size int64, models []model29) (choice29, error) {
	o := p.options29()
	sample := func() ([]byte, error) {
		b := make([]byte, min(4*p.opts.Dict, size))
		return b, readAt(src, b, (size-int64(len(b)))/2)
	}
	if p.opts.Method == MethodPPMd {
		choice := choice29{ppmd: true, matches: true, size: models[0]}
		if len(models) == 1 {
			return choice, nil
		}
		b, err := sample()
		if err != nil {
			return choice, err
		}
		smallest := 0
		for i, of := range models {
			packed, _, err := packPPMd(b, true, o.maxDistance, nil, of)
			if err != nil {
				return choice, err
			}
			if i == 0 || len(packed) < smallest {
				smallest, choice.size = len(packed), of
			}
		}
		return choice, nil
	}
	if p.opts.Search == SearchNamed && p.opts.Solid {
		return choice29{}, nil
	}
	text, err := sampleText(src, size)
	if err != nil {
		return choice29{}, err
	}
	if !text.readsAsText() || !p.triesPPMd() {
		return choice29{searches: p.opts.Search == SearchAuto && !text.declinesFilters()}, nil
	}
	b, err := sample()
	if err != nil {
		return choice29{}, err
	}
	o.passes = 0
	choice, _, err := p.textTrial(b, o, models)
	return choice, err
}

// stream29 codes a member as it is read. It gives false if out stopped it.
func (p *Packer) stream29(src io.ReaderAt, size int64, c *chain, out packedFunc) (bool, error) {
	o := p.options29()
	named := p.opts.Search == SearchNamed
	// PPMd with a named filter leaves the chain out. See codeWhole.
	filtersPPMd := named && p.opts.Method == MethodPPMd
	var e *encoder29
	models := p.models
	if c != nil && !filtersPPMd {
		e = c.rar29
		if e.ppmd != nil {
			models = models[:1]
		}
	} else {
		e = newEncoder29(o, p.models)
	}
	choice, err := p.choose29(src, size, models)
	if err != nil {
		return false, err
	}
	r := io.NewSectionReader(src, 0, size)
	if choice.ppmd {
		j := &ppmdJob{
			r: r, size: size, matches: choice.matches, maxDistance: o.maxDistance,
			of: choice.size, coded: e.remember,
		}
		if e.ppmd != nil {
			j.model, j.of = e.ppmd.Clone(), e.size
		}
		if filtersPPMd {
			if j.filter, err = newFilters29(p.opts.Filter, size); err != nil {
				return false, err
			}
		}
		model, err := j.encode(out)
		if err != nil || model == nil {
			return false, err
		}
		e.ppmd, e.size = model, j.of
		return true, nil
	}
	var choose chooser29
	switch {
	case named:
		if choose, err = namedChooser(filterRange{p.opts.Filter, 0, size}); err != nil {
			return false, err
		}
	case choice.searches:
		effort := effortForLevel29(p.opts.Level)
		choose = func(part []byte, start int64) ([]filterRange, error) {
			if !searchApplies(part) {
				return nil, nil
			}
			return pieceFilters(p.opts.Gang, part, start, o, effort)
		}
	}
	return e.streamLZ(r, size, choose, out)
}

// namedChooser cuts a named filter at the segments that a member is read in.
func namedChooser(r filterRange) (chooser29, error) {
	unit, chunk, err := r.filter.chunking()
	if err != nil {
		return nil, err
	}
	step, end := chunk, r.end
	if n := r.end - r.start; n <= chunk {
		step = n
	} else if tail := n % chunk; tail < unit {
		end -= tail
	}
	return func(part []byte, start int64) ([]filterRange, error) {
		stop := start + int64(len(part))
		var out []filterRange
		for from := r.start + max(start-r.start, 0)/step*step; from < min(end, stop); {
			to := min(from+step, end)
			lo, hi := max(from, start), min(to, stop)
			if lo == from && hi == to || hi-lo >= unit {
				out = append(out, filterRange{r.filter, lo, hi})
			}
			from = to
		}
		return out, nil
	}, nil
}
