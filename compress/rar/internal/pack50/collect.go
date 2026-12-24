// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the match collector of src/codec/rar50/encoder.rs of
// the crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package pack50

import "github.com/xo/magic/compress/rar/internal/match"

// treeHistoryRatio is how many times its own length the history of a run can
// be for the run to use a tree.
const treeHistoryRatio = 4

// stretchesAhead is the number of the positions after a match whose stretches
// measurePast asks for.
const stretchesAhead = 8

// found holds the matches of a block, which every pass of the optimal parse
// prices.
type found struct {
	runs []match.Run
	// starts tells where the runs of each position start, and where the last
	// ones end.
	starts []uint32
	// commits are the matches that were long enough to take without a search
	// inside them.
	commits []match.Committed
}

// collector finds the matches of the blocks of a run. The blocks come in order.
type collector struct {
	tree      *match.Tree
	stretches *stretchIndex
	links     *match.Links
	noise     match.Noise
	// journalFrom is the position where the descents go to the journal of the
	// tree, or -1.
	journalFrom int
}

// stretchIndex is an index of stretches that knows which positions it holds.
type stretchIndex struct {
	*match.Stretches
	// next is the first position that is not in the index.
	next int
}

// catchUp takes in the positions from oldest to start that have a stretch.
func (s *stretchIndex) catchUp(input []byte, oldest, start int) {
	for pos := max(s.next, oldest); pos < min(start, len(input)+1-maxMatch); pos++ {
		s.Insert(input, pos)
		s.next = pos + 1
	}
}

func (s *stretchIndex) insert(input []byte, pos int) int {
	if pos < len(input)+1-maxMatch {
		s.next = pos + 1
	}
	return s.Insert(input, pos)
}

func (s *stretchIndex) rebase(base int) {
	if s.next == 0 || base == 0 {
		return
	}
	s.Rebase(base, s.next-1)
	s.next = max(s.next-base, 0)
}

// handedTree is the tree of a run for the run after it, so that the next run
// does not put its history in a tree again. It does not change the output.
type handedTree struct {
	tree      *match.Tree
	stretches *stretchIndex
	// These are positions in the stream: the one that position 0 of the tree
	// is, the first one that is missing from the tree, and the end and the
	// start of the run that made the tree.
	origin, from, end, cells int64
}

// adopt gives the tree of h for a run of combined that starts at start, or nil
// if h does not hold what the run would put in a tree. combined starts at
// origin in the stream.
func (h *handedTree) adopt(combined []byte, start int, origin int64, p *parse) (*match.Tree, *stretchIndex) {
	if !searchesTree(len(combined), start, p) ||
		h.end != origin+int64(start) || origin < h.origin || h.from < origin ||
		h.tree.Window() < finderWindow(p, len(combined)) ||
		!match.NoiseCellsAgree(combined, 0, start+1-match.NoiseReach, start, int((h.cells-origin)&(match.NoiseCell-1))) {
		return nil, nil
	}
	base := int(origin - h.origin)
	h.tree.Rebase(base, int(h.end-h.origin)-1)
	h.stretches.rebase(base)
	h.tree.Insert(combined, int(h.from-origin), start, treeLimit(combined, p), p.treeCut())
	return h.tree, h.stretches
}

// finderWindow gives how far back a parse of reach bytes must remember.
func finderWindow(p *parse, reach int) int {
	return max(min(p.reach, reach), blockSize)
}

// treeLimit gives how far a descent compares at each position.
func treeLimit(combined []byte, p *parse) func(int) int {
	nice := p.niceLength()
	return func(pos int) int {
		return min(len(combined)-pos, nice)
	}
}

// searchesTree tells whether a parse of a window from start uses a tree. A tree
// finds more than chains do, but each position of the history costs a descent.
func searchesTree(window, start int, p *parse) bool {
	return int64(min(start, p.reach)) <= int64(window-start)*treeHistoryRatio
}

// reset makes l ready for a run of combined that starts at start. A tree can be
// nil. With handOn, takeTree gives the tree of the run at the end.
func (l *collector) reset(c *coder, combined []byte, start int, tree *match.Tree, stretches *stretchIndex, handOn bool) {
	p := &c.parse
	l.noise.Reset(start)
	l.journalFrom = -1
	l.tree, l.stretches, l.links = nil, nil, nil
	if !searchesTree(len(combined), start, p) {
		c.links = match.NewLinks(combined, max(start-p.reach, 0), len(combined), c.links)
		l.links = c.links
		return
	}
	window := finderWindow(p, len(combined))
	oldest := max(start-p.reach, 0)
	if tree == nil {
		if handOn {
			// A later run can reach farther back than this one.
			tree = match.NewTree(finderWindow(p, match.NoPosition))
		} else {
			tree = match.NewTree(window)
		}
		tree.Insert(combined, oldest, start, treeLimit(combined, p), p.treeCut())
	}
	if stretches == nil || !stretches.Serves(window) {
		stretches = &stretchIndex{Stretches: match.NewStretches(window, maxMatch)}
	}
	stretches.catchUp(combined, oldest, start)
	l.tree, l.stretches = tree, stretches
	if handOn && tree.Journals() && len(combined)-start >= p.niceLength() {
		l.journalFrom = len(combined) + 1 - p.niceLength()
	}
}

// takeTree gives the tree and its index as they were before the descents that
// the end of the window cut short, and where these start. The tree is nil if
// it cannot be handed on.
func (l *collector) takeTree() (*match.Tree, *stretchIndex, int) {
	if l.tree == nil || l.journalFrom < 0 {
		return nil, nil, 0
	}
	l.tree.TakeBack()
	return l.tree, l.stretches, l.journalFrom
}

// commit notes the match that the parse takes at pos, if it is long enough, and
// gives where it ends, or 0. before is where the runs of pos start.
func (f *found) commit(before, pos, end, nice int) int {
	if len(f.runs) == before {
		return 0
	}
	run := f.runs[len(f.runs)-1]
	reach := min(int(run.Length), end-pos, maxMatch)
	if reach < nice {
		return 0
	}
	f.commits = append(f.commits, match.Committed{
		Start: pos, End: pos + reach, Length: run.Length, Distance: run.Distance,
	})
	return pos + reach
}

// collect puts the matches of the block of combined from start to end in f.
func (l *collector) collect(f *found, combined []byte, start, end int, p *parse) {
	f.runs, f.starts, f.commits = f.runs[:0], f.starts[:0], f.commits[:0]
	if l.tree != nil {
		l.collectTree(f, combined, start, end, p)
	} else {
		l.collectLinks(f, combined, start, end, p)
	}
	f.starts = append(f.starts, uint32(len(f.runs)))
}

func (l *collector) collectLinks(f *found, combined []byte, start, end int, p *parse) {
	nice, through := p.niceLength(), start
	for pos := start; pos < end; pos++ {
		before := len(f.runs)
		f.starts = append(f.starts, uint32(before))
		limit := min(end-pos, maxMatch)
		if pos < through || pos == 0 || limit < 4 || l.noise.Skips(combined, pos) {
			continue
		}
		f.runs = l.links.Improving(combined, pos, limit, min(pos, p.reach), p.cut, nice, f.runs)
		if at := f.commit(before, pos, end, nice); at != 0 {
			through = at
		}
	}
}

func (l *collector) collectTree(f *found, combined []byte, start, end int, p *parse) {
	nice, through, cut := p.niceLength(), start, p.treeCut()
	for pos := start; pos < end; pos++ {
		before := len(f.runs)
		f.starts = append(f.starts, uint32(before))
		stretch := l.stretches.insert(combined, pos)
		if l.journalFrom >= 0 && pos == l.journalFrom {
			l.tree.StartJournal()
		}
		left := len(combined) - pos
		if left < 4 || l.noise.Skips(combined, pos) {
			continue
		}
		limit := min(left, nice)
		if pos < through {
			// The parse steps over this position, but a later search can
			// need it.
			f.runs = l.tree.Matches(combined, pos, limit, 0, cut, f.runs)
			continue
		}
		far := min(pos, p.reach)
		f.runs = l.tree.Matches(combined, pos, limit, far, cut, f.runs)
		if n := len(f.runs); n > before && int(f.runs[n-1].Length) == limit && limit < min(left, maxMatch) {
			l.measurePast(f, combined, before, pos, min(left, maxMatch), far, stretch)
		}
		if at := f.commit(before, pos, end, nice); at != 0 {
			through = at
		}
	}
}

// measurePast measures the longest run of pos to its real end, because the tree
// stops at the nice length. The nearest copy of the stretch at pos, and those
// of the stretches after it, take its place if they reach farther. stretch is
// the newest position with the same stretch as pos.
func (l *collector) measurePast(f *found, combined []byte, before, pos, limit, far, stretch int) {
	last := &f.runs[len(f.runs)-1]
	last.Length = uint32(match.Length(combined, pos, int(last.Distance), limit))
	reach := int(last.Length)
	if reach >= limit {
		return
	}
	var dists [1 + stretchesAhead]int
	l.stretches.DistancesAhead(combined, pos, dists[1:])
	dists[0] = match.NoPosition
	if stretch < pos {
		dists[0] = pos - stretch
	}
	length, dist := reach, 0
	for _, d := range dists {
		if d > far {
			continue
		}
		n := match.Length(combined, pos, d, limit)
		if n > length || n == length && n > reach && d < dist {
			length, dist = n, d
		}
	}
	if length <= reach {
		return
	}
	// The distances rise with the lengths, so a run that is not nearer drops
	// out.
	for len(f.runs) > before && int(f.runs[len(f.runs)-1].Distance) >= dist {
		f.runs = f.runs[:len(f.runs)-1]
	}
	if len(f.runs)-before == match.TreeMaxRuns {
		copy(f.runs[before:], f.runs[before+1:])
		f.runs = f.runs[:len(f.runs)-1]
	}
	f.runs = append(f.runs, match.Run{Length: uint32(length), Distance: uint32(dist)})
}
