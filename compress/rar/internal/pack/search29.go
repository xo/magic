// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/filter_search.rs, and the search for filters of
// src/rar15_40/write.rs, of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: it has only what
// RAR 2.9 uses, and the entropy of a block is that of internal/match.

package pack

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"math/bits"
	"slices"
	"sync"

	"github.com/xo/magic/compress/rar/internal/gang"
	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// screenSample is the bytes that tell whether a filter is worth a trial,
	// and screenAlignment keeps the channels of a sample in place.
	screenSample    = 128 << 10
	screenAlignment = 12
	deltaEdgeSkip   = 64
	tableScanWindow = 2 << 10
	maxTableStride  = 32
	// trialSpan is the part of a member that has one window in a trial.
	trialSpan   = 256 << 10
	trialWindow = 64 << 10
	textSample  = 8192
	audioSample = 8192
	// searchPiece is how much of a member is searched for filters at once.
	searchPiece = 4 << 20
	// x86SampleSpan is the part of a range of code that has one sample.
	x86SampleSpan = 1 << 20
	// randomBits is the entropy above which bytes look random.
	randomBits = 7.5
)

// effort29 is how hard the levels look for filters.
type effort29 uint8

const (
	effortFull effort29 = iota
	effortReduced
	effortLeast
)

func effortForLevel29(level int) effort29 {
	switch level {
	case 1:
		return effortLeast
	case 2:
		return effortReduced
	}
	return effortFull
}

// skips tells whether a search is no use, since the bytes look random.
func (e effort29) skips(data []byte) bool {
	return e != effortFull && entropy(data) > randomBits && differencesLookRandom(data)
}

func entropy(data []byte) float64 {
	counts := match.Counts(data)
	return match.Entropy(&counts)
}

func differencesLookRandom(data []byte) bool {
	const windows, window = 16, 256
	segment := len(data) / windows
	var counts [4][256]uint32
	count := func(b []byte) {
		for i, v := range b {
			for stride := 1; stride <= min(i, 4); stride++ {
				counts[stride-1][v-b[i-stride]]++
			}
		}
	}
	if segment < window {
		count(data)
	} else {
		for i := range windows {
			start := i*segment + (segment-window)/2
			count(data[start : start+window])
		}
	}
	for i := range counts {
		if match.Entropy(&counts[i]) <= randomBits {
			return false
		}
	}
	return true
}

// filterSearch29 looks for the filters of a piece of a member.
type filterSearch29 struct {
	// offset is where the piece starts in the member.
	offset     int64
	exhaustive bool
	effort     effort29
	repeats    *farRepeats
	piece      int
	gang       *gang.Gang
}

func newFilterSearch29(offset int64, o options29, effort effort29, repeats *farRepeats, piece int) *filterSearch29 {
	return &filterSearch29{offset: offset, exhaustive: o.passes > 1, effort: effort, repeats: repeats, piece: piece}
}

// screening gives the options that compare filters.
func screening(o options29) options29 {
	return options29{candidates: min(o.candidates, 8), maxDistance: o.maxDistance}
}

// size gives the packed size of bytes with filters.
func (s *filterSearch29) size(data []byte, filters []filterSpan, o options29) (int, error) {
	packed, err := s.encode(data, filters, o)
	return len(packed), err
}

func (s *filterSearch29) encode(data []byte, filters []filterSpan, o options29) ([]byte, error) {
	if s.effort != effortFull {
		o.maxDistance = min(o.maxDistance, max(len(data), 1))
	}
	e := newEncoder29(o, nil)
	packed, _, _, err := e.tryLZ(data, s.offset, s.ranges(filters, 0))
	return packed, err
}

// filterSpan is a filter on a part of the bytes that are searched.
type filterSpan struct {
	filter Filter
	span
}

// ranges places filters in the member. The bytes that they count from start
// at.
func (s *filterSearch29) ranges(filters []filterSpan, at int) []filterRange {
	if len(filters) == 0 {
		return nil
	}
	out := make([]filterRange, len(filters))
	for i, f := range filters {
		base := s.offset + int64(at)
		out[i] = filterRange{f.filter, base + int64(f.start), base + int64(f.end)}
	}
	return out
}

// filtered gives bytes after filters that count from them. The bytes start at
// at in the piece.
func (s *filterSearch29) filtered(data []byte, at int, filters ...filterSpan) ([]byte, error) {
	out := bytes.Clone(data)
	_, err := applyFilters(out, s.offset+int64(at), s.ranges(filters, at))
	return out, err
}

func whole(f Filter, n int) filterSpan {
	return filterSpan{f, span{0, n}}
}

func delta(channels int) Filter {
	return Filter{Kind: FilterDelta, Channels: channels}
}

// kinds gives the filters that are tried on the whole piece.
func (s *filterSearch29) kinds(data []byte) []Filter {
	var kinds []Filter
	if s.effort == effortFull {
		kinds = append(kinds, Filter{Kind: FilterItanium})
	}
	for channels := 1; channels <= 4; channels++ {
		kinds = append(kinds, delta(channels))
		if isAudio(data, channels) || audioBeatsDelta(data, channels) && !s.missesRepeats(data, channels) {
			kinds = append(kinds, Filter{Kind: FilterAudio, Channels: channels})
		}
	}
	if s.effort == effortFull {
		for _, width := range []int{24, 48, 96, 192} {
			if len(data) >= width {
				kinds = append(kinds, Filter{Kind: FilterRGB, Width: width})
			}
		}
	}
	return kinds
}

func (s *filterSearch29) missesRepeats(data []byte, channels int) bool {
	comparesWhole := s.exhaustive || len(data) <= trialSpan
	return s.repeats != nil && s.repeats.matter(s.piece, channels, !comparesWhole)
}

// textBytes counts the bytes of ASCII text.
func textBytes(b []byte) int {
	n := 0
	for _, v := range b {
		if v == '\t' || v == '\n' || v == '\r' || v >= 0x20 && v <= 0x7e {
			n++
		}
	}
	return n
}

// searchApplies tells whether filters can help. They do not help text.
func searchApplies(data []byte) bool {
	if len(data) <= 2*textSample {
		sample := data[:min(len(data), textSample)]
		return len(sample) != 0 && textBytes(sample)*100/len(sample) < 95
	}
	samples := min(16, len(data)/textSample)
	stride := len(data) / samples
	text := 0
	for i := range samples {
		text += textBytes(data[i*stride:][:textSample])
	}
	return text*100/(samples*textSample) < 95
}

func screenWins(filtered, baseline int) bool {
	return filtered*100 < baseline*99
}

// sampleOf gives the middle of n bytes.
func sampleOf(n int) span {
	if n <= screenSample {
		return span{0, n}
	}
	start := (n - screenSample) / 2 / screenAlignment * screenAlignment
	return span{start, start + screenSample}
}

// screen gives the filters that make a sample smaller.
func (s *filterSearch29) screen(data []byte, o options29) ([]Filter, error) {
	at := sampleOf(len(data))
	sample := data[at.start:at.end]
	if len(sample) < screenAlignment {
		return nil, nil
	}
	screen := screening(o)
	baseline, err := s.size(sample, nil, screen)
	if err != nil {
		return nil, err
	}
	var kept []Filter
	var best Filter
	smallest := 0
	kinds := s.kinds(data)
	sizes := make([]int, len(kinds))
	err = s.gang.Each(len(kinds), func(i int) error {
		// The offset of the sample is left out, as in rars. Only the filter of
		// Itanium code can tell.
		filtered, err := s.filtered(sample, 0, whole(kinds[i], len(sample)))
		if err != nil {
			return err
		}
		sizes[i], err = s.size(filtered, nil, screen)
		return err
	})
	if err != nil {
		return nil, err
	}
	for i, f := range kinds {
		n := sizes[i]
		if !screenWins(n, baseline) {
			continue
		}
		if len(kept) == 0 || n < smallest {
			best, smallest = f, n
		}
		kept = append(kept, f)
	}
	if len(kept) == 0 || s.exhaustive {
		return kept, nil
	}
	filtered, err := s.filtered(sample, 0, whole(best, len(sample)))
	if err != nil {
		return nil, err
	}
	n, err := s.size(filtered, nil, o)
	if err != nil {
		return nil, err
	}
	if baseline, err = s.size(sample, nil, o); err != nil || !screenWins(n, baseline) {
		return nil, err
	}
	return kept, nil
}

// x86Samples gives the samples of a range of code.
func x86Samples(r span) []span {
	parts := max((r.len()+x86SampleSpan-1)/x86SampleSpan, 1)
	out := make([]span, parts)
	for i := range out {
		start := r.start + int(int64(r.len())*int64(i)/int64(parts))
		end := r.start + int(int64(r.len())*int64(i+1)/int64(parts))
		within := sampleOf(end - start)
		out[i] = span{start + within.start, start + within.end}
	}
	return out
}

// code29 is the ranges of code where a filter pays.
type code29 struct {
	kept []span
	// rejected tells that a range did not pay.
	rejected bool
	// jumps tells that jumps pay somewhere, and callsOnly that they cost
	// somewhere.
	jumps, callsOnly bool
}

var (
	filterCalls = Filter{Kind: FilterE8}
	filterJumps = Filter{Kind: FilterE8E9}
)

// price gives the size of the samples of a range of code, after a filter if f
// is not nil.
func (s *filterSearch29) price(data []byte, r span, f *Filter, o options29) (int, error) {
	total := 0
	for _, within := range x86Samples(r) {
		b := data[within.start:within.end]
		if f != nil {
			var err error
			if b, err = s.filtered(b, within.start, whole(*f, len(b))); err != nil {
				return 0, err
			}
		}
		n, err := s.size(b, nil, o)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func (s *filterSearch29) screenCode(data []byte, ranges []span, o options29) (code29, error) {
	if s.effort == effortLeast {
		return code29{kept: ranges, jumps: len(ranges) != 0}, nil
	}
	if !s.exhaustive {
		o = screening(o)
	}
	var code code29
	var paired []span
	var pairs []int
	helped := false
	for _, r := range ranges {
		if min(r.len(), screenSample) < screenAlignment {
			continue
		}
		baseline, err := s.price(data, r, nil, o)
		if err != nil {
			return code, err
		}
		pair, err := s.price(data, r, &filterJumps, o)
		if err != nil {
			return code, err
		}
		if pair <= baseline {
			helped = helped || pair < baseline
			code.kept = append(code.kept, r)
			paired, pairs = append(paired, r), append(pairs, pair)
			continue
		}
		calls, err := s.price(data, r, &filterCalls, o)
		if err != nil {
			return code, err
		}
		if calls < baseline {
			helped, code.callsOnly = true, true
			code.kept = append(code.kept, r)
		}
	}
	if !helped {
		return code29{}, nil
	}
	code.rejected = len(code.kept) < len(ranges)
	code.jumps = len(paired) != 0
	for i, r := range paired {
		if code.callsOnly {
			break
		}
		calls, err := s.price(data, r, &filterCalls, o)
		if err != nil {
			return code, err
		}
		code.callsOnly = calls < pairs[i]
	}
	return code, nil
}

// finalists gives the filters that the code asks for.
func (c *code29) finalists(n int) [][]filterSpan {
	covered := 0
	for _, r := range c.kept {
		covered += r.len()
	}
	sparse := covered*10 < n*9
	var out [][]filterSpan
	add := func(f Filter) {
		if c.rejected || sparse {
			specs := make([]filterSpan, 0, len(c.kept))
			for _, r := range c.kept {
				specs = append(specs, filterSpan{f, r})
			}
			out = append(out, specs)
		}
		if !c.rejected {
			out = append(out, []filterSpan{whole(f, n)})
		}
	}
	if c.jumps {
		add(filterJumps)
	}
	if c.callsOnly {
		add(filterCalls)
	}
	return out
}

// table is a part of a piece whose bytes are near those a stride before.
type table struct {
	span
	stride int
}

// strideOf gives the stride of a table, or 0 if a window is not from one.
func strideOf(window []byte) int {
	var hits [maxTableStride + 1]int
	current := window[maxTableStride:]
	best := 0
	for stride := 1; stride <= maxTableStride; stride++ {
		behind := window[maxTableStride-stride:]
		n := 0
		for i, b := range current {
			if b-behind[i]+2 <= 4 {
				n++
			}
		}
		hits[stride] = n
		best = max(best, n)
	}
	if best*100 < len(current)*40 {
		return 0
	}
	for stride := 1; ; stride++ {
		if hits[stride]*100 >= best*95 {
			return stride
		}
	}
}

func findTables(data []byte) []table {
	var tables []table
	for start := 0; start+tableScanWindow <= len(data); start += tableScanWindow {
		end := start + tableScanWindow
		stride := strideOf(data[start:end])
		if stride == 0 {
			continue
		}
		if n := len(tables); n != 0 && tables[n-1].stride == stride && tables[n-1].end == start {
			tables[n-1].end = end
			continue
		}
		tables = append(tables, table{span{start, end}, stride})
	}
	if n := len(tables); n != 0 {
		last := &tables[n-1]
		if last.end == len(data)-len(data)%tableScanWindow {
			tail := data[last.end:]
			if len(tail) > maxTableStride && strideOf(tail) == last.stride {
				last.end = len(data)
			}
		}
	}
	return slices.DeleteFunc(tables, func(t table) bool {
		return t.len() < 2*tableScanWindow || isZeros(data[t.start:t.end-t.stride])
	})
}

// isZeros tells whether nearly all bytes are 0, which a delta filter leaves as
// they are.
func isZeros(b []byte) bool {
	return bytes.Count(b, []byte{0})*16 >= len(b)*15
}

// screenTables keeps the tables where a delta filter pays.
func (s *filterSearch29) screenTables(data []byte, tables []table, o options29) ([]table, error) {
	screen := screening(o)
	var kept []table
	for _, t := range tables {
		at := sampleOf(t.len())
		sample := data[t.start+at.start : t.start+at.end]
		if len(sample) < screenAlignment {
			continue
		}
		plain, err := s.size(sample, nil, screen)
		if err != nil {
			return nil, err
		}
		filtered, err := s.filtered(sample, 0, whole(delta(t.stride), len(sample)))
		if err != nil {
			return nil, err
		}
		n, err := s.size(filtered, nil, screen)
		if err != nil {
			return nil, err
		}
		if screenWins(n, plain) {
			kept = append(kept, t)
		}
	}
	return kept, nil
}

// outsideCode keeps the tables that are not smaller as code.
func (s *filterSearch29) outsideCode(data []byte, tables []table, code *code29, o options29) ([]table, error) {
	screen := screening(o)
	kind := filterCalls
	if code.jumps {
		kind = filterJumps
	}
	var kept []table
	for _, t := range tables {
		asCode, asTable := 0, 0
		for _, within := range x86Samples(t.span) {
			if !slices.ContainsFunc(code.kept, func(c span) bool {
				return c.start < within.end && within.start < c.end
			}) {
				continue
			}
			sample := data[within.start:within.end]
			filtered, err := s.filtered(sample, within.start, whole(kind, len(sample)))
			if err != nil {
				return nil, err
			}
			n, err := s.size(filtered, nil, screen)
			if err != nil {
				return nil, err
			}
			asCode += n
			if filtered, err = s.filtered(sample, 0, whole(delta(t.stride), len(sample))); err != nil {
				return nil, err
			}
			if n, err = s.size(filtered, nil, screen); err != nil {
				return nil, err
			}
			asTable += n
		}
		if asCode >= asTable {
			kept = append(kept, t)
		}
	}
	return kept, nil
}

// graft puts tables in the place of other filters.
func graft(specs []filterSpan, tables []table) []filterSpan {
	if len(tables) == 0 {
		return specs
	}
	var out []filterSpan
	for _, spec := range specs {
		start := spec.start
		for _, t := range tables {
			if t.end <= start {
				continue
			}
			if t.start >= spec.end {
				break
			}
			if t.start > start {
				out = append(out, filterSpan{spec.filter, span{start, t.start}})
			}
			start = max(start, t.end)
		}
		if start < spec.end {
			out = append(out, filterSpan{spec.filter, span{start, spec.end}})
		}
	}
	for _, t := range tables {
		out = append(out, filterSpan{delta(t.stride), t.span})
	}
	slices.SortStableFunc(out, func(a, b filterSpan) int { return cmp.Compare(a.start, b.start) })
	return out
}

// deltaRange gives the range of a delta filter that leaves out the edges.
func deltaRange(n, channels int) (span, bool) {
	if channels == 0 || n <= deltaEdgeSkip*2+channels*8 {
		return span{}, false
	}
	start := deltaEdgeSkip + (channels-deltaEdgeSkip%channels)%channels
	end := n - deltaEdgeSkip
	end -= (end - start) % channels
	return span{start, end}, start+channels*8 <= end
}

// finalists gives the choices of filters that are worth a trial. The first one
// is no filter.
func (s *filterSearch29) finalists(data []byte, o options29) ([][]filterSpan, error) {
	kinds, err := s.screen(data, o)
	if err != nil {
		return nil, err
	}
	tables, err := s.screenTables(data, findTables(data), o)
	if err != nil {
		return nil, err
	}
	found := [][]filterSpan{nil}
	code, err := s.screenCode(data, disjoint(x86Ranges(data)), o)
	if err != nil {
		return nil, err
	}
	carried := false
	if len(code.kept) != 0 {
		if tables, err = s.outsideCode(data, tables, &code, o); err != nil {
			return nil, err
		}
		carried = len(tables) != 0
		for _, specs := range code.finalists(len(data)) {
			found = append(found, graft(specs, tables))
		}
	}
	if len(tables) != 0 && !carried {
		found = append(found, graft(nil, tables))
	}
	for _, f := range kinds {
		found = append(found, []filterSpan{whole(f, len(data))})
		if f.Kind == FilterDelta {
			if r, ok := deltaRange(len(data), f.Channels); ok {
				found = append(found, []filterSpan{{f, r}})
			}
		}
	}
	kept := found[:0]
	for _, specs := range found {
		if !slices.ContainsFunc(kept, func(k []filterSpan) bool { return slices.Equal(k, specs) }) {
			kept = append(kept, specs)
		}
	}
	return kept, nil
}

// trial gives the size of the samples of a piece with filters.
func (s *filterSearch29) trial(data []byte, specs []filterSpan, o options29, seen map[trialKey]int) (int, error) {
	parts := max((len(data)+trialSpan-1)/trialSpan, 1)
	total := 0
	for i := range parts {
		start := int(int64(len(data)) * int64(i) / int64(parts))
		end := int(int64(len(data)) * int64(i+1) / int64(parts))
		start += max(end-start-trialWindow, 0) / 2
		end = min(start+trialWindow, end)
		window := data[start:end]
		var cut []filterSpan
		for _, spec := range specs {
			if from, to := max(spec.start, start), min(spec.end, end); from < to {
				cut = append(cut, filterSpan{spec.filter, span{from - start, to - start}})
			}
		}
		if len(cut) != 0 {
			var err error
			if window, err = s.filtered(window, start, cut...); err != nil {
				return 0, err
			}
		}
		key := trialKey{i, sha256.Sum256(window)}
		n, ok := seen[key]
		if !ok {
			var err error
			if n, err = s.size(window, nil, o); err != nil {
				return 0, err
			}
			seen[key] = n
		}
		total += n
	}
	return total, nil
}

// trialKey names a sample that was packed before.
type trialKey struct {
	window int
	sum    [sha256.Size]byte
}

// ranked gives the finalists that are left after a trial.
func (s *filterSearch29) ranked(data []byte, o options29) ([][]filterSpan, error) {
	finalists, err := s.finalists(data, o)
	if err != nil || len(finalists) == 1 || s.exhaustive {
		return finalists, err
	}
	screen := screening(o)
	best, smallest := -1, 0
	seen := make(map[trialKey]int)
	for i, specs := range finalists {
		var n int
		if len(data) <= trialSpan {
			n, err = s.size(data, specs, screen)
		} else {
			// In a long piece, the choice of no filter has no trial.
			if i == 0 {
				continue
			}
			if len(finalists) == 2 {
				best = i
				break
			}
			n, err = s.trial(data, specs, screen, seen)
		}
		if err != nil {
			return nil, err
		}
		if best < 0 || n < smallest {
			best, smallest = i, n
		}
	}
	return finalists[best : best+1], nil
}

// choose gives the best filters for a piece. Its packed bytes come along if
// they are known.
func (s *filterSearch29) choose(data []byte, o options29) ([]filterSpan, []byte, error) {
	finalists, err := s.ranked(data, o)
	if err != nil || len(finalists) == 1 {
		return finalists[0], nil, err
	}
	type coded struct {
		specs  []filterSpan
		packed []byte
	}
	best, err := try(s.gang, len(finalists), func(i int) (coded, int, error) {
		b, err := s.encode(data, finalists[i], o)
		return coded{finalists[i], b}, len(b), err
	})
	return best.specs, best.packed, err
}

// pieceFilters gives the filters of a long part of a member, which starts at
// offset. It searches a piece at a time.
func pieceFilters(g *gang.Gang, data []byte, offset int64, o options29, effort effort29) ([]filterRange, error) {
	parse := o
	parse.passes = 0
	repeats := newFarRepeats(data, searchPiece, o.maxDistance)
	pieces := make([][]filterRange, (len(data)+searchPiece-1)/searchPiece)
	err := g.Each(len(pieces), func(i int) error {
		start := i * searchPiece
		piece := data[start:min(start+searchPiece, len(data))]
		if !searchApplies(piece) || effort.skips(piece) {
			return nil
		}
		s := newFilterSearch29(offset+int64(start), o, effort, repeats, i)
		s.gang = g
		found, _, err := s.choose(piece, parse)
		pieces[i] = s.ranges(found, 0)
		return err
	})
	return slices.Concat(pieces...), err
}

// textScore counts the bytes of samples that are text.
type textScore struct {
	printable, nul, total, padding int
}

func (t textScore) readsAsText() bool {
	return t.total != 0 && t.nul*100 <= t.total && t.printable*100 >= t.total*85
}

func (t textScore) declinesFilters() bool {
	return t.readsAsText() && t.padding*4 < t.total+t.padding
}

// textOffsets gives where the samples of n bytes start.
func textOffsets(n int64) [3]int64 {
	last := max(n-textSample, 0)
	return [3]int64{0, last / 2, last}
}

func scoreText(data []byte) textScore {
	var t textScore
	for _, start := range textOffsets(int64(len(data))) {
		t.add(data[start:min(int(start)+textSample, len(data))])
	}
	return t
}

func (t *textScore) add(b []byte) {
	for i := 0; i < len(b); {
		c := b[i]
		if c == 0 {
			run := 1
			for i+run < len(b) && b[i+run] == 0 {
				run++
			}
			i += run
			if run < 16 {
				t.nul += run
				t.total += run
			} else {
				t.padding += run
			}
			continue
		}
		n := 0
		switch {
		case c > 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' || c == ' ':
			n = 1
		case c >= 0xc2 && c <= 0xf4:
			lead := 2
			if c >= 0xf0 {
				lead = 4
			} else if c >= 0xe0 {
				lead = 3
			}
			if i+lead > len(b) {
				return
			}
			n = lead
			for _, v := range b[i+1 : i+lead] {
				if v&0xc0 != 0x80 {
					n = 0
				}
			}
		}
		if n == 0 {
			t.total++
			i++
			continue
		}
		t.printable += n
		t.total += n
		i += n
	}
}

// isAudio tells whether the bytes of each channel are near each other.
func isAudio(data []byte, channels int) bool {
	if len(data) < channels*64 {
		return false
	}
	total, small, compared := 0, 0, 0
	for _, at := range textOffsets(int64(len(data))) {
		start := int(at)
		end := min(start+audioSample, len(data))
		start += (channels - start%channels) % channels
		for c := range channels {
			for i := start + c + channels; i < end; i += channels {
				d := abs(int(data[i]) - int(data[i-channels]))
				d = min(d, 256-d)
				total += d
				if d <= 8 {
					small++
				}
				compared++
			}
		}
	}
	return total <= compared*24 && small*100 >= compared*55
}

// audioBeatsDelta compares the entropy that an audio filter and a delta filter
// leave.
func audioBeatsDelta(data []byte, channels int) bool {
	if len(data) < channels*64 {
		return false
	}
	n := min(len(data), audioSample)
	windows := min(len(data)/n, 8)
	var plain, asDelta, asAudio float64
	for i := range windows {
		start := int(int64(len(data)-n) * int64(i) / int64(max(windows-1, 1)))
		window := data[start : start+n]
		plain += planeBits(window, 1)
		asDelta += planeBits(encodeDelta(window, channels), channels)
		asAudio += planeBits(encodeAudio(window, channels), channels)
		if asAudio > float64(plain*1.1) && asAudio > float64((i+1)*n) {
			return false
		}
	}
	return asAudio < asDelta && asAudio < float64(plain*0.98)
}

func planeBits(data []byte, channels int) float64 {
	n := len(data)
	var total float64
	for c := range channels {
		size := (n - c + channels - 1) / channels
		plane := data[:size]
		data = data[size:]
		total += float64(entropy(plane) * float64(len(plane)))
	}
	return total
}

// farRepeats tells which pieces repeat bytes of far before, which an audio
// filter makes different.
type farRepeats struct {
	data         []byte
	piece, reach int
	mu           sync.Mutex
	pieces       [4][]pieceRepeats
}

type pieceRepeats struct {
	size, within, across int
}

const (
	farRepeat     = 64 << 10
	sampledBits   = 6
	repeatsMatter = 160
)

func newFarRepeats(data []byte, piece, reach int) *farRepeats {
	return &farRepeats{data: data, piece: max(piece, 1), reach: reach}
}

func (f *farRepeats) matter(piece, channels int, within bool) bool {
	if !within && len(f.data) <= f.piece {
		return false
	}
	found := f.of(channels)[piece]
	n := found.across
	if within {
		n += found.within
	}
	return n > found.size/(repeatsMatter<<sampledBits)
}

// of gives the counts of each piece. Several goroutines can ask.
func (f *farRepeats) of(channels int) []pieceRepeats {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pieces[channels-1] == nil {
		f.pieces[channels-1] = f.count(channels)
	}
	return f.pieces[channels-1]
}

func (f *farRepeats) count(channels int) []pieceRepeats {
	type seen struct{ at, check uint32 }
	slots := 1
	if n := min(len(f.data), f.reach) >> sampledBits * 2; n > 1 {
		slots = 1 << bits.Len(uint(n-1))
	}
	last := make([]seen, slots)
	pieces := make([]pieceRepeats, (len(f.data)+f.piece-1)/f.piece)
	coded := 0
	for i := range pieces {
		piece := f.data[i*f.piece : min((i+1)*f.piece, len(f.data))]
		pieces[i].size = len(piece)
		for block := range slices.Chunk(piece, maxDeltaFilterBlock-maxDeltaFilterBlock%channels) {
			for c := range channels {
				var previous byte
				var before, tail uint64
				for at := c; at < len(block); at += channels {
					before = before<<8 | tail>>56
					tail = tail<<8 | uint64(previous-block[at])
					previous = block[at]
					coded++
					hash := tail * 0x9e37_79b9_7f4a_7c15
					if hash>>(64-sampledBits) != 0 {
						continue
					}
					check := (tail ^ uint64(uint32(before))*0xd6e8_feb8_6659_fd93) * 0xbf58_476d_1ce4_e5b9
					now := seen{uint32(coded), uint32(check>>32) | 1}
					slot := &last[int(hash>>32)&(slots-1)]
					old := *slot
					*slot = now
					distance := int(now.at - old.at)
					if old.check != now.check || distance < farRepeat || distance > f.reach {
						continue
					}
					if source := (coded - distance - 1) / f.piece; source == i {
						pieces[i].within++
					} else {
						pieces[i].across++
						pieces[source].across++
					}
				}
			}
		}
	}
	return pieces
}
