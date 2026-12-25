// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/filter_search.rs and the search of
// src/rar50/write/filter_policy.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"cmp"
	"hash/crc64"
	"slices"
)

const (
	// searchPiece is the size of the parts in which a large member is
	// searched.
	searchPiece = 4 << 20
	// sampleSize is the size of a sample, and sampleAlign keeps the channels
	// of its deltas where they are in the member.
	sampleSize  = 128 << 10
	sampleAlign = 12
	// edgeSkip is the size of the header and the trailer that a delta leaves
	// out.
	edgeSkip = 64
	// sampleSpan is the size of the part of a region that a sample stands for.
	sampleSpan = 4 << 20
	// repeatShare is the number of operands in which one must gain a repeat.
	repeatShare = 32
	// A trial takes a window of trialWindow bytes from the middle of each
	// trialSpan bytes.
	trialSpan   = 256 << 10
	trialWindow = 64 << 10
)

// These judge whether data is text, which no filter helps.
const (
	textSample  = 8192
	textSamples = 16
)

// textBytes gives how many bytes of b are characters of ASCII text.
func textBytes(b []byte) int {
	n := 0
	for _, v := range b {
		if v >= 0x20 && v <= 0x7e || v == '\t' || v == '\n' || v == '\r' {
			n++
		}
	}
	return n
}

// searchApplies tells whether a search for a filter of data is worth starting.
func searchApplies(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if len(data) <= textSample*2 {
		sample := data[:min(len(data), textSample)]
		return textBytes(sample)*100/len(sample) < 95
	}
	samples := min(textSamples, len(data)/textSample)
	stride := len(data) / samples
	n := 0
	for i := range samples {
		n += textBytes(data[i*stride:][:textSample])
	}
	return n*100/(samples*textSample) < 95
}

// search chooses the filters of data. It judges a filter on samples, either by
// coding them or by a guess of what they cost.
type search struct {
	c *coder
	// full is the parse of the member, and screen is a faster one.
	full, screen parse
	// offset is where the data starts in its member.
	offset int64
	// piece tells that the data is a part of a larger member. E8 is then
	// always measured next to E8E9.
	piece bool
	// guess makes the search guess costs, for the fast levels.
	guess bool
	// crew is what lets pieces be searched at the same time, or nil.
	crew  *crew
	heads [1 << costBits]uint32
	buf   []byte
}

// newSearch makes a search for members that p parses.
func newSearch(v7 bool, p parse) *search {
	s := &search{c: newCoder(v7, p)}
	s.guess = p.cut <= 8
	return s
}

// setParse sets the parse that the filters are for.
func (s *search) setParse(p parse) {
	s.full, s.screen = p, p
	if p.optimal {
		s.screen.optimal = false
	} else {
		s.screen.lazy = false
	}
}

// member gives the filters of a whole member.
func (s *search) member(data []byte, p parse) []Filter {
	if len(data) <= searchPiece {
		s.setParse(p)
		s.offset, s.piece = 0, false
		return s.choose(data)
	}
	var pieces []segment
	size := max(p.reach, maxBlock)
	for at := 0; at < len(data); at += min(size, len(data)-at) {
		end := at + min(size, len(data)-at)
		for start := at; start < end; start += searchPiece {
			pieces = append(pieces, segment{start: start, end: min(start+searchPiece, end), offset: int64(start)})
		}
	}
	return s.pieces(nil, data, pieces, p)
}

// pieces adds the filters of each piece of data to all.
func (s *search) pieces(all []Filter, data []byte, pieces []segment, p parse) []Filter {
	found := make([][]Filter, len(pieces))
	_ = s.crew.each(len(pieces), func(i int) error { // It gives no error, because no piece does.
		h := s.crew.lendSearch(s)
		at := pieces[i]
		found[i] = h.part(data[at.start:at.end], at.offset, p)
		s.crew.giveBackSearch(h)
		return nil
	})
	for i, at := range pieces {
		for _, f := range found[i] {
			a, b := f.span(int64(at.end - at.start))
			all = append(all, f.ranged(int64(at.start)+a, int64(at.start)+b))
		}
	}
	return all
}

// part gives the filters of a part of a member that starts at offset. Their
// ranges count from the start of the part. The filters convert 32-bit offsets,
// so a part that passes 4 GiB has none.
func (s *search) part(data []byte, offset int64, p parse) []Filter {
	if offset+int64(len(data)) > filterReach || !searchApplies(data) {
		return nil
	}
	if p.optimal {
		// The parse of a search is not slower than that of level 4.
		p.nice, p.passes, p.cut = min(p.nice, 64), min(p.passes, 2), min(p.cut, 32)
	}
	s.setParse(p)
	s.offset, s.piece = offset, true
	return s.choose(data)
}

// transformed gives data, which starts at offset in the data of the search,
// under filters. The result is good until the next call.
func (s *search) transformed(data []byte, offset int, filters []Filter) []byte {
	s.buf = append(s.buf[:0], data...)
	blocks := []block{{end: len(data)}}
	segments := []segment{{end: len(data), offset: s.offset + int64(offset)}}
	if err := filterBlocks(s.buf, blocks, filters, segments); err != nil {
		panic(err) // The search only makes filters that are right.
	}
	return s.buf
}

// packed gives the size of data as a member.
func (s *search) packed(data []byte, p parse) int {
	s.c.parse = p
	return len(s.c.whole(data, splitBlocks(data, true)))
}

// priced gives what a sample packs to under the fast parse, or a guess of it.
func (s *search) priced(data []byte, guess bool) int {
	if guess {
		return int((s.guessBits(data) + 7) / 8)
	}
	return s.packed(data, s.screen)
}

// wins tells whether a filter makes a sample enough smaller.
func wins(filtered, plain int) bool {
	return filtered*100 < plain*99
}

// sampleOf gives where the sample of n bytes is.
func sampleOf(n int) extent {
	if n <= sampleSize {
		return extent{0, n}
	}
	start := (n - sampleSize) / 2 / sampleAlign * sampleAlign
	return extent{start, start + sampleSize}
}

// samplesOf gives where the samples of a region of code are.
func samplesOf(region extent) []extent {
	parts := max((region.len()+sampleSpan-1)/sampleSpan, 1)
	all := make([]extent, 0, parts)
	for i := range parts {
		start := region.start + int(int64(region.len())*int64(i)/int64(parts))
		end := region.start + int(int64(region.len())*int64(i+1)/int64(parts))
		e := sampleOf(end - start)
		all = append(all, extent{start + e.start, start + e.end})
	}
	return all
}

// choose gives the filters of data, which can be none.
func (s *search) choose(data []byte) []Filter {
	all := s.finalists(data)
	if len(all) == 1 {
		return nil
	}
	best, least := 0, -1
	keep := func(i, n int) {
		if least < 0 || n < least {
			best, least = i, n
		}
	}
	if len(data) <= trialSpan {
		for i, filters := range all {
			switch {
			case len(filters) == 0:
				keep(i, s.priced(data, s.guess))
			case s.guess:
				keep(i, s.priced(s.transformed(data, 0, filters), true))
			default:
				s.c.parse = s.screen
				keep(i, s.filteredSize(data, filters))
			}
		}
		return all[best]
	}
	// The windows do not show all that a filter gains, so the plain data does
	// not take part. A screen has seen each filter win.
	if len(all) == 2 {
		return all[1]
	}
	seen := make(map[seenWindow]int)
	for i, filters := range all[1:] {
		keep(i+1, s.trial(data, filters, seen))
	}
	return all[best]
}

// filteredSize gives the size of data as a member with filters.
func (s *search) filteredSize(data []byte, filters []Filter) int {
	var (
		packed []byte
		err    error
	)
	if s.offset != 0 {
		packed, err = s.c.filtered(data, filters, s.offset)
	} else {
		packed, err = s.c.member(data, filters)
	}
	if err != nil {
		panic(err) // The search only makes filters that are right.
	}
	return len(packed)
}

var ecma = crc64.MakeTable(crc64.ECMA)

// seenWindow is a window of a trial, by its number and the hash of its bytes.
type seenWindow struct {
	index int
	hash  uint64
}

// trial gives what the windows of data pack to under filters.
func (s *search) trial(data []byte, filters []Filter, seen map[seenWindow]int) int {
	parts := (len(data) + trialSpan - 1) / trialSpan
	total := 0
	for i := range parts {
		start := int(int64(len(data)) * int64(i) / int64(parts))
		end := int(int64(len(data)) * int64(i+1) / int64(parts))
		start += max(end-start-trialWindow, 0) / 2
		end = min(start+trialWindow, end)
		var cut []Filter
		for _, f := range filters {
			a, b := f.span(int64(len(data)))
			a, b = max(a, int64(start)), min(b, int64(end))
			if a < b {
				cut = append(cut, f.ranged(a-int64(start), b-int64(start)))
			}
		}
		window := data[start:end]
		if len(cut) != 0 {
			window = s.transformed(window, start, cut)
		}
		key := seenWindow{i, crc64.Checksum(window, ecma)}
		n, ok := seen[key]
		if !ok {
			n = s.priced(window, s.guess)
			seen[key] = n
		}
		total += n
	}
	return total
}

// finalists gives the lists of filters that are worth a trial. The first one is
// empty.
func (s *search) finalists(data []byte) [][]Filter {
	kinds := s.screenKinds(data)
	tables := s.screenTables(data, tableRegions(data))
	all := [][]Filter{nil}
	carried := false
	if code := s.screenCode(data, codeRegions(data)); len(code.kept) != 0 {
		tables = s.tablesOutside(data, tables, &code)
		carried = len(tables) != 0
		for _, filters := range code.finalists(len(data)) {
			all = append(all, graft(filters, tables, len(data)))
		}
	}
	if len(tables) != 0 && !carried {
		all = append(all, graft(nil, tables, len(data)))
	}
	for _, f := range kinds {
		all = append(all, []Filter{f})
		if f.Kind == Delta {
			if start, end, ok := deltaRange(len(data), f.Channels); ok {
				all = append(all, []Filter{f.ranged(int64(start), int64(end))})
			}
		}
	}
	// Two of them can be the same filters over the same bytes.
	same := func(a, b Filter) bool {
		a1, a2 := a.span(int64(len(data)))
		b1, b2 := b.span(int64(len(data)))
		return a.Kind == b.Kind && a.Channels == b.Channels && a1 == b1 && a2 == b2
	}
	kept := all[:0]
	for _, filters := range all {
		if !slices.ContainsFunc(kept, func(k []Filter) bool {
			return slices.EqualFunc(k, filters, same)
		}) {
			kept = append(kept, filters)
		}
	}
	return kept
}

// screenKinds gives the filters over the whole data that make a sample
// smaller, of those that no scanner finds.
func (s *search) screenKinds(data []byte) []Filter {
	e := sampleOf(len(data))
	sample := data[e.start:e.end]
	if len(sample) < sampleAlign {
		return nil
	}
	plain := s.priced(sample, s.guess)
	var kept []Filter
	best, least := Filter{}, 0
	for _, f := range []Filter{
		{Kind: ARM}, {Kind: Delta, Channels: 1}, {Kind: Delta, Channels: 2},
		{Kind: Delta, Channels: 3}, {Kind: Delta, Channels: 4},
	} {
		n := s.priced(s.transformed(sample, 0, []Filter{f}), s.guess)
		if !wins(n, plain) {
			continue
		}
		if len(kept) == 0 || n < least {
			best, least = f, n
		}
		kept = append(kept, f)
	}
	if len(kept) == 0 {
		return nil
	}
	// The parse of the member can find what the fast one needs a filter for.
	// The best filter must win under that parse too.
	n := s.packed(s.transformed(sample, 0, []Filter{best}), s.full)
	if !wins(n, s.packed(sample, s.full)) {
		return nil
	}
	return kept
}

// pairs gives the prices of n pairs. price gives the price of one side of a
// pair, by a guess or by coding it. A narrow win by a guess is coded.
func (s *search) pairs(n int, price func(i, side int, guess bool) int) [][2]int {
	all := make([][2]int, n)
	for i := range all {
		if s.guess {
			a, b := price(i, 0, true), price(i, 1, true)
			if b >= a || b*5 < a*3 {
				all[i] = [2]int{a, b}
				continue
			}
		}
		all[i] = [2]int{price(i, 0, false), price(i, 1, false)}
	}
	return all
}

// screenTables gives the tables whose samples delta makes smaller.
func (s *search) screenTables(data []byte, tables []table) []table {
	prices := s.pairs(len(tables), func(i, side int, guess bool) int {
		t := tables[i]
		e := sampleOf(t.len())
		sample := data[t.start+e.start : t.start+e.end]
		if side == 1 {
			sample = s.transformed(sample, 0, []Filter{{Kind: Delta, Channels: t.stride}})
		}
		return s.priced(sample, guess)
	})
	var kept []table
	for i, t := range tables {
		if wins(prices[i][1], prices[i][0]) {
			kept = append(kept, t)
		}
	}
	return kept
}

// code is what a screen of the regions of x86 code gives.
type code struct {
	kept []extent
	// rejected tells that the filter makes a region larger, so that it cannot
	// cover the whole data.
	rejected bool
	// jumps tells that E8E9 is worth a trial, and calls that E8 is.
	jumps, calls bool
}

// screenCode gives the regions that an x86 filter makes smaller.
func (s *search) screenCode(data []byte, regions []extent) code {
	if s.guess {
		return s.countCode(data, regions)
	}
	price := func(region extent, filters ...Filter) int {
		n := 0
		for _, e := range samplesOf(region) {
			sample := data[e.start:e.end]
			if len(filters) != 0 {
				sample = s.transformed(sample, e.start, filters)
			}
			n += s.priced(sample, false)
		}
		return n
	}
	type region struct {
		extent
		pair int // The price under E8E9, or -1 if that is no gain.
	}
	var kept []region
	helped := false
	for _, r := range regions {
		if sampleOf(r.len()).len() < sampleAlign {
			continue
		}
		plain, pair := price(r), price(r, Filter{Kind: E8E9})
		if pair <= plain {
			helped = helped || pair < plain
			kept = append(kept, region{r, pair})
		} else if price(r, Filter{Kind: E8}) < plain {
			// Jumps that are short and dense cost more than the calls gain.
			helped = true
			kept = append(kept, region{r, -1})
		}
	}
	if !helped {
		return code{}
	}
	c := code{rejected: len(kept) < len(regions)}
	for _, r := range kept {
		c.kept = append(c.kept, r.extent)
		c.jumps = c.jumps || r.pair >= 0
		c.calls = c.calls || r.pair < 0
	}
	if c.jumps && s.piece {
		c.calls = true
	}
	for _, r := range kept {
		if c.calls {
			break
		}
		c.calls = price(r.extent, Filter{Kind: E8}) < r.pair
	}
	return c
}

// countCode is screenCode by the number of the operands that repeat.
func (s *search) countCode(data []byte, regions []extent) code {
	var c code
	pays := func(gain, opcodes int) bool {
		return gain > 0 && gain*repeatShare >= opcodes
	}
	for _, r := range regions {
		g := operandGain(data[r.start:r.end], int64(r.start))
		switch {
		case pays(g.calls+g.jumps, g.opcodes):
			if g.jumps >= 0 {
				c.jumps = true
			} else {
				c.calls = true
			}
		case pays(g.calls, g.opcodes):
			c.calls = true
		default:
			continue
		}
		c.kept = append(c.kept, r)
	}
	c.rejected = len(c.kept) < len(regions)
	return c
}

// finalists gives the x86 filters that are worth a trial on n bytes: over the
// regions, or over everything.
func (c *code) finalists(n int) [][]Filter {
	covered := 0
	for _, r := range c.kept {
		covered += r.len()
	}
	sparse := int64(covered)*10 < int64(n)*9
	var all [][]Filter
	for _, k := range []struct {
		kind Kind
		on   bool
	}{{E8E9, c.jumps}, {E8, c.calls}} {
		if !k.on {
			continue
		}
		if c.rejected || sparse {
			filters := make([]Filter, 0, len(c.kept))
			for _, r := range c.kept {
				filters = append(filters, Filter{Kind: k.kind, Start: int64(r.start), End: int64(r.end)})
			}
			all = append(all, filters)
		}
		if !c.rejected {
			all = append(all, []Filter{{Kind: k.kind}})
		}
	}
	return all
}

// tablesOutside drops the tables in code that the x86 filter makes smaller than
// delta does.
func (s *search) tablesOutside(data []byte, tables []table, c *code) []table {
	kind := E8
	if c.jumps {
		kind = E8E9
	}
	prices := s.pairs(len(tables), func(i, side int, guess bool) int {
		n := 0
		for _, e := range samplesOf(tables[i].extent) {
			if !slices.ContainsFunc(c.kept, func(r extent) bool {
				return r.start < e.end && e.start < r.end
			}) {
				continue
			}
			sample := data[e.start:e.end]
			if side == 1 {
				sample = s.transformed(sample, 0, []Filter{{Kind: Delta, Channels: tables[i].stride}})
			} else {
				sample = s.transformed(sample, e.start, []Filter{{Kind: kind}})
			}
			n += s.priced(sample, guess)
		}
		return n
	})
	var kept []table
	for i, t := range tables {
		if prices[i][0] >= prices[i][1] {
			kept = append(kept, t)
		}
	}
	return kept
}

// graft gives filters with the tables cut out of them, and a delta over each
// table.
func graft(filters []Filter, tables []table, n int) []Filter {
	if len(tables) == 0 {
		return filters
	}
	var all []Filter
	for _, f := range filters {
		start, end := f.span(int64(n))
		for _, t := range tables {
			if int64(t.end) <= start {
				continue
			}
			if int64(t.start) >= end {
				break
			}
			if int64(t.start) > start {
				all = append(all, f.ranged(start, int64(t.start)))
			}
			start = max(start, int64(t.end))
		}
		if start < end {
			all = append(all, f.ranged(start, end))
		}
	}
	for _, t := range tables {
		all = append(all, Filter{Kind: Delta, Channels: t.stride, Start: int64(t.start), End: int64(t.end)})
	}
	slices.SortStableFunc(all, func(a, b Filter) int {
		return cmp.Compare(a.Start, b.Start)
	})
	return all
}

// deltaRange gives the range of n bytes without its edges, whose ends are at
// the start of a record.
func deltaRange(n, channels int) (start, end int, ok bool) {
	if n <= edgeSkip*2+channels*8 {
		return 0, 0, false
	}
	start = edgeSkip + (channels-edgeSkip%channels)%channels
	end = n - edgeSkip
	end -= (end - start) % channels
	return start, end, start+channels*8 <= end
}
