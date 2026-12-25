// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the blocks and the members of
// src/codec/rar50/encoder.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// blockSize is the input of a block. A block grows by this size while the
	// data does not change.
	blockSize = 64 << 10
	// maxBlock is the most input of a block that grows.
	maxBlock = 1 << 20
	// driftShare is the part of the bytes of a chunk that can be distributed
	// in another way than those of the block that takes it.
	driftShare = 128
)

// parse tells how hard the encoder looks for matches.
type parse struct {
	// cut is the most candidates of a position.
	cut int
	// reach is the greatest distance.
	reach int
	// greedy, lazy and optimal tell which parse it is. The last one that is
	// set counts.
	greedy, lazy, optimal bool
	lookahead             int
	// nice is the length of a match that ends a search.
	nice       int
	passes     int
	impatience uint8
}

func (p *parse) niceLength() int {
	return min(max(p.nice, 8), maxMatch)
}

func (p *parse) treeCut() match.Cut {
	return match.Cut{Nodes: p.cut, Impatience: p.impatience}
}

// coder codes blocks. It keeps the memory of a block for the next one.
type coder struct {
	parse
	v7      bool
	opt     *optimal
	col     collector
	noise   match.Noise
	links   *match.Links
	payload []byte
	// window is the memory for runs that need a copy.
	window []byte
	// out holds the packed bytes of a block.
	out []byte
	// crew is what lets blocks be coded at the same time, or nil.
	crew *crew
	// history is the data of a run that is coded next to other runs, coded
	// holds its packed blocks, and ends tells where each one ends.
	history, coded []byte
	ends           []int
}

func newCoder(v7 bool, p parse) *coder {
	return &coder{parse: p, v7: v7, opt: &optimal{}}
}

// block is a block of a run. end counts from the start of the run.
type block struct {
	end     int
	last    bool
	records []record
}

// splitter tells where a block ends, from the bytes of the member before any
// filter.
type splitter struct {
	counts [256]uint32
	total  int
}

func (s *splitter) reset() {
	*s = splitter{}
}

func (s *splitter) add(counts *[256]uint32, n int) {
	for i, c := range counts {
		s.counts[i] += c
	}
	s.total += n
}

// extend tells whether the open block takes chunk, and adds it if so.
func (s *splitter) extend(chunk []byte) bool {
	n := len(chunk)
	if s.total == 0 || n == 0 || s.total+n > maxBlock {
		return false
	}
	counts := match.Counts(chunk)
	misplaced := uint64(0)
	for i, c := range counts {
		a, b := uint64(c)*uint64(s.total), uint64(s.counts[i])*uint64(n)
		if a > b {
			misplaced += a - b
		} else {
			misplaced += b - a
		}
	}
	if misplaced/uint64(s.total) > uint64(n)/driftShare {
		return false
	}
	s.add(&counts, n)
	return true
}

// splitBlocks gives the blocks of data, which ends its member if last is set.
func splitBlocks(data []byte, last bool) []block {
	var (
		blocks []block
		s      splitter
	)
	for at := 0; at < len(data); {
		s.reset()
		end := min(at+blockSize, len(data))
		counts := match.Counts(data[at:end])
		s.add(&counts, end-at)
		for end < len(data) {
			next := min(end+blockSize, len(data))
			if !s.extend(data[end:next]) {
				break
			}
			end = next
		}
		blocks = append(blocks, block{end: end, last: last && end == len(data)})
		at = end
	}
	return blocks
}

// run is what code codes: the blocks of combined from start to its end. The
// bytes before start are the history. origin is the position of combined in the
// stream, which only a tree that is handed on needs.
type run struct {
	combined []byte
	start    int
	origin   int64
	blocks   []block
	handed   *handedTree
	handOn   bool
}

// code calls emit with each block of r. With handOn, it gives the tree of the
// run if that can be handed on. emit must not keep the bytes.
func (c *coder) code(r *run, emit func(packed []byte) error) (*handedTree, error) {
	if len(r.blocks) == 0 {
		return nil, nil
	}
	if !c.optimal {
		return nil, c.codeLinked(r, emit)
	}
	var (
		tree      *match.Tree
		stretches *stretchIndex
	)
	if r.handed != nil {
		tree, stretches = r.handed.adopt(r.combined, r.start, r.origin, &c.parse)
	}
	c.col.reset(c, r.combined, r.start, tree, stretches, r.handOn)
	at := r.start
	q := c.blocks(emit)
	for _, b := range r.blocks {
		start, end := at, r.start+b.end
		// Only the search for matches needs the block before this one.
		h := q.coder()
		c.col.collect(&h.opt.found, r.combined, start, end, &c.parse)
		if err := q.add(h, func() {
			tokens := h.opt.parseBlock(r.combined, start, end, &h.parse, b.records, h.v7)
			h.out = h.appendTokens(h.out[:0], tokens, b.records, b.last)
		}); err != nil {
			break // Close gives the error too.
		}
		at = end
	}
	if err := q.Close(); err != nil {
		return nil, err
	}
	if !r.handOn {
		return nil, nil
	}
	h := &handedTree{origin: r.origin, end: r.origin + int64(len(r.combined)), cells: r.origin + int64(r.start)}
	var from int
	if h.tree, h.stretches, from = c.col.takeTree(); h.tree == nil {
		return nil, nil
	}
	h.from = r.origin + int64(from)
	return h, nil
}

// codeLinked is code for the parses that only read links. It links a dictionary
// of blocks at a time.
func (c *coder) codeLinked(r *run, emit func(packed []byte) error) error {
	at, linked := r.start, r.start
	q := c.blocks(emit)
	for i, b := range r.blocks {
		start, end := at, r.start+b.end
		if end > linked {
			// The blocks before this one still read the links.
			if err := q.Close(); err != nil {
				return err
			}
			linked = end
			for _, next := range r.blocks[i+1:] {
				if r.start+next.end-at > max(c.reach, maxBlock) {
					break
				}
				linked = r.start + next.end
			}
			c.links = match.NewLinks(r.combined, max(at-c.reach, 0), linked, c.links)
		}
		h, links := q.coder(), c.links
		if err := q.add(h, func() {
			var tokens []token
			if h.lazyParse() {
				tokens = h.lazy(r.combined, start, end, links)
			} else {
				tokens = h.greedy(r.combined, start, end, links)
			}
			h.out = h.appendTokens(h.out[:0], tokens, b.records, b.last)
		}); err != nil {
			break // Close gives the error too.
		}
		at = end
	}
	return q.Close()
}

// lazyParse tells whether the parse is the lazy one, which also stands for a
// parse that takes the best match of its chains without looking ahead.
func (c *coder) lazyParse() bool {
	return !c.parse.greedy || c.parse.lazy
}

// member codes a whole member, with its filters.
func (c *coder) member(data []byte, filters []Filter) ([]byte, error) {
	if len(filters) == 0 {
		return c.whole(data, splitBlocks(data, true)), nil
	}
	if len(data) > blockSize {
		return c.filtered(data, filters, 0)
	}
	// A small member takes each filter whole.
	c.window = append(c.window[:0], data...)
	var records []record
	for _, f := range filters {
		start, end, err := f.within(len(data))
		if err != nil {
			return nil, err
		}
		if err := applyFilter(f, c.window[start:end], int64(start)); err != nil {
			return nil, err
		}
		records = append(records, record{offset: start, length: end - start, kind: f.Kind, channels: f.Channels})
	}
	return c.whole(c.window, []block{{end: len(data), last: true, records: records}}), nil
}

// filtered codes data, which starts at offset in its member, with the filters
// of its ranges, as a member of its own.
func (c *coder) filtered(data []byte, filters []Filter, offset int64) ([]byte, error) {
	blocks := splitBlocks(data, true)
	c.window = append(c.window[:0], data...)
	if err := filterBlocks(c.window, blocks, filters, []segment{{end: len(data), offset: offset}}); err != nil {
		return nil, err
	}
	return c.whole(c.window, blocks), nil
}

// whole codes the blocks of data without a history. A member without data has
// one empty block.
func (c *coder) whole(data []byte, blocks []block) []byte {
	if len(blocks) == 0 {
		blocks = []block{{last: true}}
	}
	var out []byte
	_, _ = c.code(&run{combined: data, blocks: blocks}, func(packed []byte) error {
		out = append(out, packed...)
		return nil
	})
	return out
}
