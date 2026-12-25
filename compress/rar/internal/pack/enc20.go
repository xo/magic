// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar20/encoder.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: blocks are coded one after the other, a window at a time.

package pack

import (
	"encoding/binary"
	"io"

	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	mainCount20   = 298
	offsetCount20 = 48
	levelCount20  = 19
	lengthCount   = 28
	tableCount20  = mainCount20 + offsetCount20 + lengthCount

	// block20 is how much of a member one block codes.
	block20 = 1 << 20
	// maxOffset20 is the farthest match of the format.
	maxOffset20 = 1 << 20
	maxMatch20  = 258
	// longerOffset20 is the offset from which a fresh match takes a byte off
	// its length.
	longerOffset20 = 0x2000
	// maxShort20 is the farthest match of two bytes.
	maxShort20 = 256
	// absentBits20 is the price of a symbol that has no code.
	absentBits20 = 15
	// threeByteTries20 is how many candidates the search for the nearest
	// match of three bytes looks at.
	threeByteTries20 = 16
	// totalsSpan20 is how many literal prices are summed at once.
	totalsSpan20 = 64 << 10
	// ring20 is more positions than a match can jump over.
	ring20 = 512

	// noScore20 is less than any score.
	noScore20 = -1 << 30
)

// options20 is what a level asks of the encoder.
type options20 struct {
	candidates  int
	maxDistance int
	lookahead   int
	optimal     bool
	extraPasses int
	audio       bool
	// solid codes with one fixed table, and compact is its shape.
	solid   bool
	compact bool
}

// optionsForLevel20 gives the options of a level. A level below 0 is the
// default, 3.
func optionsForLevel20(level int, solid bool, dict int) options20 {
	if level < 0 || level > 5 {
		level = 3
	}
	o := options20{
		candidates:  [...]int{32, 32, 128, 16, 64, 256}[level],
		maxDistance: min(dict, maxOffset20),
		lookahead:   1,
		solid:       solid,
	}
	if level >= 3 {
		o.lookahead = 2
		o.optimal = true
		o.compact = true
		o.extraPasses = level - 3
	}
	if solid && level == 4 {
		o.candidates = 32
	}
	o.audio = level > 1 && !solid
	return o
}

// kind20 is the kind of a token.
type kind20 uint8

const (
	noMatch20 kind20 = iota
	literal20
	repeat20
	old20
	short20
	fresh20
)

// token20 is a literal, whose byte is index, or a match. An old match holds
// the index of its offset.
type token20 struct {
	kind   kind20
	index  uint8
	length uint16
	offset uint32
}

// table20 is the code lengths of a block: the main symbols, the offsets, and
// the lengths of the old matches.
type table20 [tableCount20]uint8

func (t *table20) main() []uint8    { return t[:mainCount20] }
func (t *table20) offsets() []uint8 { return t[mainCount20 : mainCount20+offsetCount20] }
func (t *table20) lengths() []uint8 { return t[mainCount20+offsetCount20:] }

// encoder20 codes members of RAR 2.0. With a solid archive, it keeps the end
// of each member for the next one.
type encoder20 struct {
	opts    options20
	history []byte
	// lead ends the block that a reader still has the tables of, and table is
	// the table of the members in place of the fixed one. Each can be nil. Both
	// come from State.
	lead  *match.Code
	table *table20
}

// encode codes a member of size bytes and gives the packed bytes to out a
// block at a time. It stops without an error if out returns false.
func (e *encoder20) encode(r io.Reader, size int64, out packedFunc) (bool, error) {
	if size == 0 {
		return true, nil
	}
	reach := e.opts.maxDistance
	window := e.history
	c := blockCoder20{opts: e.opts, header: !e.opts.solid || len(window) == 0, table: e.table}
	if e.lead != nil {
		c.bits.WriteCode(*e.lead)
		c.header = true
	}
	for base := int64(0); base < size; {
		if n := len(window) - reach; n > 0 {
			window = window[:copy(window, window[n:])]
		}
		behind := len(window)
		window = grow(window, int(min(size-base, block20)))
		if _, err := io.ReadFull(r, window[behind:]); err != nil {
			return false, sourceError(err)
		}
		base += int64(len(window) - behind)
		more := base < size
		lz := c.codeLZ(window, behind, more)
		c.commit(window[behind:], lz, more)
		if whole := c.bits.TakeBytes(); len(whole) != 0 {
			if goesOn, err := out(whole, base); err != nil || !goesOn {
				return false, err
			}
		}
	}
	if tail := c.bits.Finish(); len(tail) != 0 {
		if goesOn, err := out(tail, size); err != nil || !goesOn {
			return false, err
		}
	}
	if e.opts.solid {
		if n := len(window) - reach; n > 0 {
			window = window[:copy(window, window[n:])]
		}
		e.history, e.lead = window, nil
	}
	return true, nil
}

// blockCoder20 codes the blocks of one member.
type blockCoder20 struct {
	opts  options20
	audio audioCoder20
	// header tells whether the next block writes its table.
	header bool
	table  *table20 // The table of every block of a solid archive, or nil.
	bits   match.BitWriter
}

// commit writes the shortest coding of a block. The audio channels code every
// byte, so each is tried.
func (c *blockCoder20) commit(block []byte, best *match.BitWriter, more bool) {
	if c.opts.audio {
		var audio audioCoder20
		found := false
		for channels := 1; channels <= maxChannels20; channels++ {
			if len(block) < channels*64 {
				continue
			}
			coder := c.audio
			if bits := coder.code(block, channels, more); bits.ByteLen() < best.ByteLen() {
				best, audio, found = bits, coder, true
			}
		}
		if found {
			c.audio = audio
		}
	}
	c.bits.Append(best)
	c.header = !c.opts.solid
}

// codeLZ codes the block of the window from start on.
func (c *blockCoder20) codeLZ(window []byte, start int, more bool) *match.BitWriter {
	if c.opts.solid {
		tokens := parseTokens20(window, start, &c.opts, nil, nil)
		table := fixedTable20(c.opts.compact)
		if c.table != nil {
			table = *c.table
		}
		best := new(match.BitWriter)
		writeLZBlock20(best, tokens, c.header, &table, false)
		return best
	}
	var lists *matchLists20
	if c.opts.optimal {
		lists = collectMatches20(window, start, &c.opts)
	}
	tokens := parseTokens20(window, start, &c.opts, nil, lists)
	table := tableForTokens20(tokens, more)
	best := new(match.BitWriter)
	writeLZBlock20(best, tokens, true, &table, more)

	passes := 1 + c.opts.extraPasses
	if c.opts.optimal {
		passes++
	}
	for range passes {
		prices := table
		for i, n := range prices {
			if n == 0 {
				prices[i] = absentBits20
			}
		}
		model := newCostModel20(&prices)
		if lists != nil {
			tokens = parseOptimal20(window, start, lists, model)
		} else {
			tokens = parseTokens20(window, start, &c.opts, model, nil)
		}
		nextTable := tableForTokens20(tokens, more)
		next := new(match.BitWriter)
		writeLZBlock20(next, tokens, true, &nextTable, more)
		if lists != nil && useRepeats20(tokens) {
			repeatTable := tableForTokens20(tokens, more)
			repeated := new(match.BitWriter)
			writeLZBlock20(repeated, tokens, true, &repeatTable, more)
			if repeated.ByteLen() < next.ByteLen() {
				next = repeated
			}
		}
		if next.ByteLen() >= best.ByteLen() {
			break
		}
		table, best = nextTable, next
	}
	return best
}

// useRepeats20 turns each match that is the same as the one before it into a
// repeat, and tells whether there was any.
func useRepeats20(tokens []token20) bool {
	var length uint16
	var offset uint32
	swapped := false
	for i := range tokens {
		t := &tokens[i]
		if t.kind == literal20 || t.kind == repeat20 {
			continue
		}
		if t.length == length && t.offset == offset {
			t.kind = repeat20
			swapped = true
		}
		length, offset = t.length, t.offset
	}
	return swapped
}

// fixedTable20 is the table of every block of a solid archive.
func fixedTable20(compact bool) table20 {
	var t table20
	for i := range t {
		t[i] = 9
	}
	if compact {
		for i := 256; i < mainCount20; i++ {
			t[i] = 7
		}
		for i := range t.offsets() {
			t.offsets()[i] = 6
		}
		for i := range t.lengths() {
			t.lengths()[i] = 5
		}
	}
	// A fixed table is never replaced.
	t[269] = 0
	return t
}

func tableForTokens20(tokens []token20, more bool) table20 {
	var freqs [tableCount20]int
	if more {
		freqs[269] = 1
	}
	for _, t := range tokens {
		switch t.kind {
		case literal20:
			freqs[t.index]++
		case repeat20:
			freqs[256]++
		case old20:
			freqs[257+int(t.index)]++
			slot, _ := match.LengthSlot(int(t.length) - oldAdjustment20(int(t.offset)) - 2)
			freqs[mainCount20+offsetCount20+slot]++
		case short20:
			slot, _ := match.ShortSlot(int(t.offset) - 1)
			freqs[261+slot]++
		case fresh20:
			slot, _ := match.LengthSlot(int(t.length) - freshAdjustment20(int(t.offset)) - 3)
			freqs[270+slot]++
			slot, _ = match.OffsetSlot(int(t.offset) - 1)
			freqs[mainCount20+slot]++
		}
	}
	var table table20
	out := match.Lengths(table[:0], freqs[:mainCount20], match.MaxCodeBits)
	out = match.Lengths(out, freqs[mainCount20:mainCount20+offsetCount20], match.MaxCodeBits)
	match.Lengths(out, freqs[mainCount20+offsetCount20:], match.MaxCodeBits)
	return table
}

// writeLevels20 writes the lengths of the level code and the lengths of a
// table with it.
func writeLevels20(w *match.BitWriter, lengths []uint8) {
	tokens := levelTokens20(lengths)
	var freqs [levelCount20]int
	used := 0
	for _, t := range tokens {
		if freqs[t.symbol] == 0 {
			used++
		}
		freqs[t.symbol]++
	}
	var levels [levelCount20]uint8
	if used <= 1 {
		for s, f := range freqs {
			levels[s] = uint8(min(f, 1))
		}
		match.FlatLengths(levels[:])
	} else {
		match.Lengths(levels[:0], freqs[:], match.MaxCodeBits)
	}
	for _, n := range levels {
		w.Write(uint64(n), 4)
	}
	codes := match.Codes(nil, levels[:])
	for _, t := range tokens {
		w.WriteCode(codes[t.symbol])
		w.Write(uint64(t.extra), uint(t.bits))
	}
}

func writeLZBlock20(w *match.BitWriter, tokens []token20, header bool, table *table20, more bool) {
	if header {
		// This is a block of matches that does not keep the table before it.
		w.Write(0, 2)
		writeLevels20(w, table[:])
	}
	mains := match.Codes(nil, table.main())
	offsets := match.Codes(nil, table.offsets())
	lengths := match.Codes(nil, table.lengths())
	for _, t := range tokens {
		switch t.kind {
		case literal20:
			w.WriteCode(mains[t.index])
		case repeat20:
			w.WriteCode(mains[256])
		case old20:
			w.WriteCode(mains[257+int(t.index)])
			slot, extra := match.LengthSlot(int(t.length) - oldAdjustment20(int(t.offset)) - 2)
			w.WriteCode(lengths[slot])
			w.Write(uint64(extra), uint(match.LengthBits[slot]))
		case short20:
			slot, extra := match.ShortSlot(int(t.offset) - 1)
			w.WriteCode(mains[261+slot])
			w.Write(uint64(extra), uint(match.ShortBits[slot]))
		case fresh20:
			slot, extra := match.LengthSlot(int(t.length) - freshAdjustment20(int(t.offset)) - 3)
			w.WriteCode(mains[270+slot])
			w.Write(uint64(extra), uint(match.LengthBits[slot]))
			slot, extra = match.OffsetSlot(int(t.offset) - 1)
			w.WriteCode(offsets[slot])
			w.Write(uint64(extra), uint(match.OffsetBits[slot]))
		}
	}
	if more {
		w.WriteCode(mains[269])
	}
}

// levelToken20 is a symbol of the level code, and the bits after it.
type levelToken20 struct {
	symbol, bits, extra uint8
}

func levelTokens20(lengths []uint8) []levelToken20 {
	var out []levelToken20
	previous := -1
	for pos := 0; pos < len(lengths); {
		value := lengths[pos]
		run := 1
		for pos+run < len(lengths) && lengths[pos+run] == value {
			run++
		}
		switch {
		case value == 0:
			previous = 0
			pos += run
			for run != 0 {
				n := 1
				switch {
				case run >= 11:
					n = min(run, 138)
					// A rest of one or two zeros has no short code.
					if rest := run - n; rest == 1 || rest == 2 {
						n -= 3
					}
					out = append(out, levelToken20{18, 7, uint8(n - 11)})
				case run >= 3:
					n = min(run, 10)
					out = append(out, levelToken20{17, 3, uint8(n - 3)})
				default:
					out = append(out, levelToken20{})
				}
				run -= n
			}
		case previous == int(value) && run >= 3:
			pos += run
			for run != 0 {
				n := min(run, 6)
				if n >= 3 {
					out = append(out, levelToken20{16, 2, uint8(n - 3)})
				} else {
					n = 1
					out = append(out, levelToken20{symbol: value})
				}
				run -= n
			}
		default:
			out = append(out, levelToken20{symbol: value})
			previous = int(value)
			pos++
		}
	}
	return out
}

// freshAdjustment20 is what the offset of a fresh match takes off its length.
func freshAdjustment20(offset int) int {
	n := 0
	if offset >= longerOffset20 {
		n++
	}
	if offset >= 0x40000 {
		n++
	}
	return n
}

// oldAdjustment20 is what the offset of an old match takes off its length.
func oldAdjustment20(offset int) int {
	n := freshAdjustment20(offset)
	if offset > 256 {
		n++
	}
	return n
}

// matchLists20 is the matches at each position of a block, the longest last.
type matchLists20 struct {
	counts []uint8
	runs   []match.Found
}

func collectMatches20(input []byte, start int, o *options20) *matchLists20 {
	window := min(o.maxDistance+1, max(len(input), 1))
	tree := match.NewTree(window)
	near := min(window, longerOffset20)
	chain := match.NewFinderForReach(3, near, near)
	lists := &matchLists20{
		counts: make([]uint8, 0, len(input)-start),
		runs:   make([]match.Found, 0, (len(input)-start)*2),
	}
	var found []match.Run
	cut := match.Cut{Nodes: o.candidates}
	for pos := range input {
		maxOffset := min(pos, o.maxDistance)
		maxLength := min(len(input)-pos, maxMatch20)
		found = found[:0]
		if maxLength >= 4 {
			found = tree.Matches(input, pos, maxLength, maxOffset, cut, found)
		}
		if pos >= start {
			before := len(lists.runs)
			// The tree finds matches from four bytes on.
			if maxLength >= 3 {
				reach := min(maxOffset, longerOffset20-1)
				if len(found) != 0 {
					reach = min(reach, int(found[0].Distance)-1)
				}
				if offset := nearestThree20(input, pos, chain, reach); offset != 0 {
					lists.runs = append(lists.runs, match.NewFound(3, offset))
				}
			}
			for _, r := range found {
				length, offset := int(r.Length), int(r.Distance)
				if offset <= maxOffset20 && length >= 3+freshAdjustment20(offset) {
					lists.runs = append(lists.runs, match.NewFound(length, offset))
				}
			}
			lists.counts = append(lists.counts, uint8(len(lists.runs)-before))
		}
		chain.Insert(input, pos)
	}
	return lists
}

// nearestThree20 gives the offset of the nearest match of three bytes, or 0.
func nearestThree20(input []byte, pos int, chain *match.Finder, maxOffset int) int {
	c := chain.First(input, pos)
	for range threeByteTries20 {
		if c == match.NoPosition || pos-c > maxOffset {
			return 0
		}
		if sameThree20(input, c, pos) {
			return pos - c
		}
		c = chain.Previous(c)
	}
	return 0
}

func sameThree20(input []byte, a, b int) bool {
	p, q := input[a:a+3:a+3], input[b:b+3:b+3]
	return p[0] == q[0] && p[1] == q[1] && p[2] == q[2]
}

// selected20 is a match that the lazy parse can take.
type selected20 struct {
	kind   kind20
	index  int
	length int
	offset int
}

// score is the worth of a match without prices.
func (s selected20) score() int {
	if s.kind == fresh20 {
		slot, _ := match.OffsetSlot(s.offset - 1)
		return s.length*8 - 8 - int(match.OffsetBits[slot])
	}
	return s.length*8 - 4
}

// costModel20 is the prices of a parse, by the table of the parse before it.
type costModel20 struct {
	table *table20
	// cheapest is the least that the length of a fresh match costs.
	cheapest int
	totals   literalTotals20
}

func newCostModel20(table *table20) *costModel20 {
	m := &costModel20{table: table, cheapest: 1 << 30}
	for slot := range lengthCount {
		m.cheapest = min(m.cheapest, int(table[270+slot])+int(match.LengthBits[slot]))
	}
	return m
}

// score is what a match saves, or noScore20 if it has no code.
func (m *costModel20) score(s selected20, pos int) int {
	var cost int
	switch s.kind {
	case fresh20:
		n := s.length - freshAdjustment20(s.offset) - 3
		if n < 0 {
			return noScore20
		}
		slot, _ := match.LengthSlot(n)
		at, _ := match.OffsetSlot(s.offset - 1)
		cost = int(m.table[270+slot]) + int(match.LengthBits[slot]) +
			int(m.table[mainCount20+at]) + int(match.OffsetBits[at])
	case old20:
		n := s.length - oldAdjustment20(s.offset) - 2
		if n < 0 || n > 255 {
			return noScore20
		}
		slot, _ := match.LengthSlot(n)
		cost = int(m.table[257+s.index]) +
			int(m.table[mainCount20+offsetCount20+slot]) + int(match.LengthBits[slot])
	case short20:
		slot, _ := match.ShortSlot(s.offset - 1)
		cost = int(m.table[261+slot]) + int(match.ShortBits[slot])
	}
	return m.totals.between(pos, pos+s.length) - cost
}

// literalTotals20 is the sums of the prices of the literals from base on.
type literalTotals20 struct {
	base   int
	totals []uint32
}

func (l *literalTotals20) cover(table *table20, input []byte, pos, reach int) {
	want := min(pos+reach, len(input))
	if pos >= l.base && want-l.base < len(l.totals) {
		return
	}
	end := min(pos+max(reach, totalsSpan20), len(input))
	l.base = pos
	total := uint32(0)
	l.totals = append(l.totals[:0], total)
	for _, c := range input[pos:end] {
		total += uint32(table[c])
		l.totals = append(l.totals, total)
	}
}

func (l *literalTotals20) between(pos, end int) int {
	return int(l.totals[end-l.base] - l.totals[pos-l.base])
}

// shortestReaching gives the shortest length of literals that cost that many
// bits, or a length above maxLength.
func (l *literalTotals20) shortestReaching(pos, bits, maxLength int) int {
	at := pos - l.base
	base := l.totals[at]
	span := l.totals[at+1 : at+maxLength+1]
	low, high := 0, len(span)
	for low < high {
		mid := (low + high) / 2
		if int(span[mid]-base) < bits {
			low = mid + 1
		} else {
			high = mid
		}
	}
	return low + 1
}

// parser20 is the state of a lazy parse.
type parser20 struct {
	input []byte
	opts  *options20
	pairs pairTable20
	old   [4]int
	model *costModel20
	// The matches come from finder, or from lists if it is nil.
	finder *match.Finder
	lists  *matchLists20
	// inserted counts the positions of lists that are behind, and nextRun is
	// their matches.
	start, inserted, nextRun int
}

// parseTokens20 is the lazy parse. It weighs matches by the prices of model,
// or by their lengths if there is none.
func parseTokens20(input []byte, start int, o *options20, model *costModel20, lists *matchLists20) []token20 {
	p := &parser20{input: input, opts: o, model: model, lists: lists, start: start}
	if lists == nil {
		reach := min(max(o.maxDistance, 1), len(input))
		p.finder = match.NewFinderForReach(3, reach, reach)
		for pos := range start {
			p.finder.Insert(input, pos)
		}
	}
	p.pairs.init(input, start)
	tokens := make([]token20, 0, (len(input)-start)/4+16)
	var last selected20
	reach := o.lookahead + maxMatch20
	for pos := start; pos < len(input); {
		if model != nil {
			model.totals.cover(model.table, input, pos, reach)
		}
		p.pairs.advance(input, pos)
		s := p.selectMatch(pos)
		if s.kind == noMatch20 || p.literalIsBetter(pos, s) {
			tokens = append(tokens, token20{kind: literal20, index: input[pos], length: 1})
			p.insert(pos)
			pos++
			continue
		}
		t := token20{kind: s.kind, index: uint8(s.index), length: uint16(s.length), offset: uint32(s.offset)}
		if s.kind != short20 && s.length == last.length && s.offset == last.offset {
			t.kind = repeat20
		}
		tokens = append(tokens, t)
		last = s
		pushOffset20(&p.old, s.offset)
		for end := pos + s.length; pos < end; pos++ {
			p.insert(pos)
		}
	}
	return tokens
}

func pushOffset20[T int | uint32](old *[4]T, offset T) {
	old[3], old[2], old[1], old[0] = old[2], old[1], old[0], offset
}

func (p *parser20) insert(pos int) {
	if p.finder != nil {
		p.finder.Insert(p.input, pos)
		return
	}
	p.nextRun += int(p.lists.counts[p.inserted])
	p.inserted++
}

// listed gives the longest match at pos from the lists.
func (p *parser20) listed(pos int) (int, int) {
	at := pos - p.start
	first := p.nextRun
	for _, n := range p.lists.counts[p.inserted:at] {
		first += int(n)
	}
	n := int(p.lists.counts[at])
	if n == 0 {
		return 0, 0
	}
	f := p.lists.runs[first+n-1]
	return f.Length(), f.Distance()
}

func (p *parser20) selectMatch(pos int) selected20 {
	var length, offset int
	switch {
	case p.finder == nil:
		length, offset = p.listed(pos)
	case p.model != nil:
		length, offset = p.pricedFresh(pos)
	default:
		length, offset = p.longestFresh(pos)
	}
	fresh := selected20{kind: fresh20, length: length, offset: offset}
	old := p.bestOld(pos)
	if p.model == nil {
		switch {
		case length != 0 && old.kind != noMatch20 && old.length+1 >= length:
			return old
		case length != 0:
			return fresh
		case old.kind != noMatch20:
			return old
		}
		return p.nearestPair(pos)
	}
	var best selected20
	bestScore := 0
	for i := range 3 {
		s := fresh
		switch i {
		case 1:
			s = old
		case 2:
			s = p.nearestPair(pos)
		}
		if s.length == 0 {
			continue
		}
		score := p.model.score(s, pos)
		if best.kind == noMatch20 || score > bestScore || score == bestScore && s.length >= best.length {
			best, bestScore = s, score
		}
	}
	return best
}

func (p *parser20) nearestPair(pos int) selected20 {
	if offset := p.pairs.nearest(p.input, pos); offset != 0 {
		return selected20{kind: short20, length: 2, offset: offset}
	}
	return selected20{}
}

// literalIsBetter tells whether a match in the next few positions is worth
// more than current and the literals before it.
func (p *parser20) literalIsBetter(pos int, current selected20) bool {
	worth := func(s selected20, at int) int {
		if p.model != nil {
			if score := p.model.score(s, at); score != noScore20 {
				return score
			}
		}
		return s.score()
	}
	currentScore := worth(current, pos)
	for skip := 1; skip <= p.opts.lookahead && pos+skip < len(p.input); skip++ {
		next := p.selectMatch(pos + skip)
		if next.kind == noMatch20 {
			continue
		}
		literals := skip * 8
		if p.model != nil {
			literals = p.model.totals.between(pos, pos+skip)
		}
		if worth(next, pos+skip) > currentScore+literals {
			return true
		}
	}
	return false
}

// longestFresh gives the longest match of the chain, the nearest of its
// length.
func (p *parser20) longestFresh(pos int) (int, int) {
	input := p.input
	maxOffset := min(pos, p.opts.maxDistance)
	maxLength := min(len(input)-pos, maxMatch20)
	if maxOffset == 0 || maxLength < 3 {
		return 0, 0
	}
	best, bestOffset := 0, 0
	c := p.finder.First(input, pos)
	for left := p.opts.candidates; c != match.NoPosition && left != 0; left-- {
		offset := pos - c
		if offset > maxOffset {
			break
		}
		if input[c+best] == input[pos+best] && sameThree20(input, c, pos) {
			length := match.Length(input, pos, offset, maxLength)
			if length > best && length >= 3+freshAdjustment20(offset) {
				best, bestOffset = length, offset
				if length == maxLength {
					break
				}
			}
		}
		c = p.finder.Previous(c)
	}
	return best, bestOffset
}

// pricedFresh gives the match of the chain that saves the most.
func (p *parser20) pricedFresh(pos int) (int, int) {
	input, m := p.input, p.model
	maxOffset := min(pos, p.opts.maxDistance)
	maxLength := min(len(input)-pos, maxMatch20)
	if maxOffset == 0 || maxLength < 3 {
		return 0, 0
	}
	best, bestOffset, bestScore := 0, 0, noScore20
	// A match must have reach bytes to beat the best one, at the offsets from
	// first to end, which have one price.
	first, end, reach, reachScore := 0, 0, 0, noScore20
	c := p.finder.First(input, pos)
	for left := p.opts.candidates; c != match.NoPosition && left != 0; left-- {
		offset := pos - c
		if offset > maxOffset {
			break
		}
		must := 0
		if best != 0 {
			if offset < first || offset >= end || reachScore != bestScore {
				slot, _ := match.OffsetSlot(offset - 1)
				first = match.OffsetBases[slot] + 1
				end = first + 1<<match.OffsetBits[slot]
				worth := bestScore + m.cheapest + int(m.table[mainCount20+slot]) + int(match.OffsetBits[slot])
				reach = m.totals.shortestReaching(pos, max(worth, 0), maxLength)
				reachScore = bestScore
			}
			must = max(reach-1, 0)
		}
		if must < maxLength && input[c+must] == input[pos+must] && sameThree20(input, c, pos) {
			length := match.Length(input, pos, offset, maxLength)
			if length >= 3+freshAdjustment20(offset) {
				score := m.score(selected20{kind: fresh20, length: length, offset: offset}, pos)
				if best == 0 || score > bestScore || score == bestScore && length > best {
					best, bestOffset, bestScore = length, offset, score
					if length == maxLength {
						break
					}
				}
			}
		}
		c = p.finder.Previous(c)
	}
	return best, bestOffset
}

// bestOld gives the best match at one of the last four offsets.
func (p *parser20) bestOld(pos int) selected20 {
	input := p.input
	maxLength := min(len(input)-pos, maxMatch20)
	var best selected20
	if maxLength < 2 {
		return best
	}
	bestScore := 0
	for i, offset := range p.old {
		if offset == 0 || input[pos-offset] != input[pos] || input[pos-offset+1] != input[pos+1] {
			continue
		}
		length := match.Length(input, pos, offset, maxLength)
		if n := length - oldAdjustment20(offset) - 2; n < 0 || n > 255 {
			continue
		}
		s := selected20{old20, i, length, offset}
		score := 0
		if p.model != nil {
			score = p.model.score(s, pos)
		}
		if best.kind == noMatch20 || score > bestScore || score == bestScore &&
			(length > best.length || length == best.length && offset < best.offset) {
			best, bestScore = s, score
		}
	}
	return best
}

// pairTable20 holds the last position of each pair of bytes.
type pairTable20 struct {
	last    []uint32
	indexed int
}

func (t *pairTable20) init(input []byte, start int) {
	t.last = make([]uint32, 1<<16)
	t.indexed = max(start-maxShort20, 0)
	t.advance(input, start)
}

func pair(input []byte, pos int) uint16 {
	return binary.LittleEndian.Uint16(input[pos:])
}

// advance takes in the positions before pos.
func (t *pairTable20) advance(input []byte, pos int) {
	through := min(pos, max(len(input)-1, 0))
	for ; t.indexed < through; t.indexed++ {
		t.last[pair(input, t.indexed)] = uint32(t.indexed)
	}
}

// nearest gives the offset of the nearest match of two bytes, or 0. The
// position can be a few bytes ahead of the table.
func (t *pairTable20) nearest(input []byte, pos int) int {
	if len(input)-pos < 2 {
		return 0
	}
	v := pair(input, pos)
	floor := max(pos-maxShort20, 0)
	for at := pos - 1; at >= max(t.indexed, floor); at-- {
		if pair(input, at) == v {
			return pos - at
		}
	}
	if at := int(t.last[v]); at < pos && at >= floor && pair(input, at) == v {
		return pos - at
	}
	return 0
}

// noPrice20 marks a length that has no code.
const noPrice20 = 0xffff

// edgePrices20 is the prices of matches by their length: of the fresh ones for
// each adjustment, and of the old ones for each index and adjustment.
type edgePrices20 struct {
	fresh   [3][maxMatch20 + 1]uint16
	offsets [offsetCount20]uint16
	old     [4][4][maxMatch20 + 1]uint16
}

func (p *edgePrices20) fill(table *table20) {
	for adjustment := range p.fresh {
		row := &p.fresh[adjustment]
		for length := range row {
			row[length] = noPrice20
			if n := length - adjustment - 3; n >= 0 {
				slot, _ := match.LengthSlot(n)
				row[length] = uint16(table[270+slot]) + uint16(match.LengthBits[slot])
			}
		}
	}
	for slot := range p.offsets {
		p.offsets[slot] = uint16(table[mainCount20+slot]) + uint16(match.OffsetBits[slot])
	}
	for i := range p.old {
		for adjustment := range p.old[i] {
			row := &p.old[i][adjustment]
			for length := range row {
				row[length] = noPrice20
				if n := length - adjustment - 2; n >= 0 && n <= 255 {
					slot, _ := match.LengthSlot(n)
					row[length] = uint16(table[257+i]) + uint16(match.LengthBits[slot]) +
						uint16(table[mainCount20+offsetCount20+slot])
				}
			}
		}
	}
}

// candidateLengths appends the lengths that are worth a try for a match of
// longest bytes: the widest one of each slot, and longest.
func candidateLengths20(out []int, longest, adjustment int) []int {
	for slot := range lengthCount {
		length := match.LengthBases[slot] + 1<<match.LengthBits[slot] - 1 + 3 + adjustment
		if length > longest {
			break
		}
		out = append(out, length)
	}
	if len(out) == 0 || out[len(out)-1] != longest {
		out = append(out, longest)
	}
	return out
}

// reached20 is the cheapest way to a position, and its last four offsets.
type reached20 struct {
	cost uint32
	old  [4]uint32
}

const unreached20 = 1 << 31

// parseOptimal20 is the cheapest parse by the prices of model.
func parseOptimal20(input []byte, start int, lists *matchLists20, model *costModel20) []token20 {
	span := len(input) - start
	var ahead [ring20]reached20
	for i := range ahead {
		ahead[i].cost = unreached20
	}
	ahead[0].cost = 0
	steps := make([]token20, span+1)
	var lengthStore [lengthCount + 1]int
	var pairs pairTable20
	pairs.init(input, start)
	prices := new(edgePrices20)
	prices.fill(model.table)

	nextRun, committed := 0, 0
	for index := range span {
		runs := lists.runs[nextRun : nextRun+int(lists.counts[index])]
		nextRun += len(runs)
		here := ahead[index%ring20]
		ahead[index%ring20] = reached20{cost: unreached20}
		if index < committed {
			continue
		}
		pos := start + index
		limit := min(len(input)-pos, maxMatch20)

		if node, cost := &ahead[(index+1)%ring20], here.cost+uint32(model.table[input[pos]]); cost < node.cost {
			*node = reached20{cost, here.old}
			steps[index+1] = token20{kind: literal20, index: input[pos], length: 1}
		}

		longest, covered := 0, 2
		for _, run := range runs {
			reach, offset := min(run.Length(), limit), run.Distance()
			next := here.old
			pushOffset20(&next, uint32(offset))
			adjustment := freshAdjustment20(offset)
			slot, _ := match.OffsetSlot(offset - 1)
			offsetCost := here.cost + uint32(prices.offsets[slot])
			for _, length := range candidateLengths20(lengthStore[:0], reach, adjustment) {
				if length <= covered || prices.fresh[adjustment][length] == noPrice20 {
					continue
				}
				node := &ahead[(index+length)%ring20]
				if cost := offsetCost + uint32(prices.fresh[adjustment][length]); cost < node.cost {
					*node = reached20{cost, next}
					steps[index+length] = token20{kind: fresh20, length: uint16(length), offset: uint32(offset)}
				}
				longest = max(longest, length)
			}
			covered = reach
		}

		for i, offset := range here.old {
			if offset == 0 {
				continue
			}
			reach := match.Length(input, pos, int(offset), limit)
			if reach < 3 {
				continue
			}
			next := here.old
			pushOffset20(&next, offset)
			row := &prices.old[i][oldAdjustment20(int(offset))]
			for _, length := range candidateLengths20(lengthStore[:0], reach, freshAdjustment20(int(offset))) {
				if row[length] == noPrice20 {
					continue
				}
				node := &ahead[(index+length)%ring20]
				if cost := here.cost + uint32(row[length]); cost < node.cost {
					*node = reached20{cost, next}
					steps[index+length] = token20{old20, uint8(i), uint16(length), offset}
				}
				longest = max(longest, length)
			}
		}

		pairs.advance(input, pos)
		if offset := pairs.nearest(input, pos); offset != 0 {
			slot, _ := match.ShortSlot(offset - 1)
			node := &ahead[(index+2)%ring20]
			cost := here.cost + uint32(model.table[261+slot]) + uint32(match.ShortBits[slot])
			if cost < node.cost {
				next := here.old
				pushOffset20(&next, uint32(offset))
				*node = reached20{cost, next}
				steps[index+2] = token20{kind: short20, length: 2, offset: uint32(offset)}
			}
		}

		if longest >= limit {
			committed = index + longest
		}
	}

	// The way back goes to the end of steps, which is free by then.
	first := span + 1
	for at := span; at > 0; {
		t := steps[at]
		first--
		steps[first] = t
		at -= int(t.length)
	}
	return steps[first:]
}
