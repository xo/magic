// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar29/encoder.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: every member goes through one window, a block at a time.

package pack

import (
	"encoding/binary"
	"io"
	"math/bits"

	"github.com/xo/magic/compress/rar/internal/gang"
	"github.com/xo/magic/compress/rar/internal/match"
	"github.com/xo/magic/compress/rar/internal/ppmd"
)

const (
	mainCount29   = 299
	offsetCount29 = 60
	lowCount29    = 17
	levelCount29  = 20
	offsetTable29 = mainCount29
	lowTable29    = offsetTable29 + offsetCount29
	lengthTable29 = lowTable29 + lowCount29
	tableCount29  = lengthTable29 + lengthCount

	maxHistory29 = 4 << 20
	maxMatch29   = 258
	// maxRepeat29 is the longest match at an old offset.
	maxRepeat29 = 257
	// block29 is how much of a member one parse covers.
	block29 = 64 << 10

	// longKeyCandidates is the most candidates of a parse whose chains can go
	// by six bytes, and longKeySpan the least data for that.
	longKeyCandidates = 16
	longKeySpan       = 1 << 20

	// minChain29 is the shortest match that a chain of four bytes finds.
	minChain29 = 4
	// maxThree29 is the farthest match of three bytes.
	maxThree29 = 0x2000 - 1
	// nearLimit29 is the length from which no near match is looked for.
	nearLimit29 = 8
	// randomBits29 is the entropy above which a block looks random.
	randomBits29 = 7.5
)

// table29 is the code lengths of a block: the main symbols, the offsets, the
// low bits of the offsets, and the lengths of the old matches.
type table29 [tableCount29]uint8

// alphabets29 is where each alphabet starts, and where the last one ends.
var alphabets29 = [...]int{0, offsetTable29, lowTable29, lengthTable29, tableCount29}

// options29 is what a level asks of the matches of RAR 2.9.
type options29 struct {
	candidates  int
	lazy        bool
	maxDistance int
	// passes is how many times the shortest path is priced, or 0 for none.
	passes int
	// split cuts a block where its statistics change.
	split bool
	// near also looks for short matches that the chains do not have.
	near bool
	// skipAfter is after how many misses a random block is searched less, or
	// 0 for never.
	skipAfter int
}

// optionsForLevel29 gives the options of a level. A level below 0 is the
// default, which is no level of its own.
func optionsForLevel29(level int, dict int) options29 {
	o := options29{candidates: 128, lazy: true, near: true, split: true, maxDistance: min(dict, maxHistory29)}
	switch level {
	case 1:
		o.candidates, o.lazy, o.near, o.split, o.skipAfter = 8, false, false, false, 16
	case 2:
		o.candidates, o.near, o.skipAfter = 16, false, 128
	case 3:
		o.candidates = 64
	case 4:
		o.candidates, o.passes = 64, 1
	case 5:
		o.passes = 3
	}
	return o
}

// walksFew tells whether the parse looks at few candidates.
func (o *options29) walksFew() bool {
	return o.candidates >= 1 && o.candidates <= longKeyCandidates && o.passes == 0
}

// keysLong tells whether the chains go by six bytes. differences is for data
// that is mostly differences of a filter.
func (o *options29) keysLong(span int64, differences bool) bool {
	return (o.walksFew() || differences && o.candidates > 0 && o.passes == 0) && span >= longKeySpan
}

// token29 is a match, or a literal if its offset is 0. A literal holds its
// byte in length.
type token29 struct {
	offset uint32
	length uint16
}

// kind29 is how a match is coded.
type kind29 uint8

const (
	noCode29 kind29 = iota
	// again29 is the last match again.
	again29
	repeat29
	short29
	fresh29
)

// coded29 is the symbols of a match.
type coded29 struct {
	kind kind29
	// index is the place of an old offset, or the slot of a short one.
	index       uint8
	lengthSlot  uint8
	offsetSlot  uint8
	lengthExtra uint16
	offsetExtra uint32
}

// state29 is the last matches, as the reader keeps them.
type state29 struct {
	old        [4]uint32
	lastOffset uint32
	lastLength uint32
}

// code gives the symbols of a match, or noCode29 if it has none.
func (s *state29) code(length, offset int) coded29 {
	at := uint32(offset)
	if s.lastLength == uint32(length) && at == s.lastOffset && length != 0 {
		return coded29{kind: again29}
	}
	if length >= 2 && length <= maxRepeat29 {
		for i, old := range s.old {
			if old == at {
				slot, extra := match.LengthSlot(length - 2)
				return coded29{kind: repeat29, index: uint8(i), lengthSlot: uint8(slot), lengthExtra: uint16(extra)}
			}
		}
	}
	if length == 2 {
		if offset > 256 {
			return coded29{}
		}
		slot, extra := match.ShortSlot(offset - 1)
		return coded29{kind: short29, index: uint8(slot), offsetExtra: uint32(extra)}
	}
	n := length - freshAdjustment20(offset) - 3
	if n < 0 || n > 255 {
		return coded29{}
	}
	slot, extra := match.LengthSlot(n)
	offsetSlot, offsetExtra := match.OffsetSlot(offset - 1)
	return coded29{
		kind: fresh29, lengthSlot: uint8(slot), lengthExtra: uint16(extra),
		offsetSlot: uint8(offsetSlot), offsetExtra: uint32(offsetExtra),
	}
}

// remember makes a match the last one.
func (s *state29) remember(length, offset int) {
	at, n := uint32(offset), uint32(length)
	if s.lastLength != 0 && at == s.lastOffset && n == s.lastLength {
		return
	}
	end := 3
	if length >= 2 && length <= maxRepeat29 {
		for i, old := range s.old {
			if old == at {
				end = i
				break
			}
		}
	}
	copy(s.old[1:end+1], s.old[:end])
	s.old[0] = at
	s.lastOffset, s.lastLength = at, n
}

// estimate is the score of a match before there are prices, or false if it
// has no code.
func (s *state29) estimate(length, offset int) (int, bool) {
	c := s.code(length, offset)
	cost := 2
	switch c.kind {
	case noCode29:
		return 0, false
	case repeat29:
		cost = 5 + int(match.LengthBits[c.lengthSlot])
	case short29:
		cost = 5 + int(match.ShortBits[c.index])
	case fresh29:
		cost = 8 + int(match.LengthBits[c.lengthSlot]) + int(match.OffsetBits[c.offsetSlot])
		if c.offsetSlot > 9 {
			cost += 4
		}
	}
	return length*8 - cost, true
}

// offer puts a match in best if it is the better one.
func (s *state29) offer(best *match.Candidate, length, offset, least int) {
	if length < least {
		return
	}
	if score, ok := s.estimate(length, offset); ok {
		match.Candidate{Length: length, Distance: offset, Score: score}.Offer(best)
	}
}

// near29 holds the newest position of each hash of three bytes.
type near29 [1 << 14]uint32

const noTriple29 = ^uint32(0)

func (n *near29) slot(data []byte, pos int) *uint32 {
	d := data[pos : pos+3 : pos+3]
	v := uint32(d[0])<<16 | uint32(d[1])<<8 | uint32(d[2])
	return &n[v*2_654_435_761>>18]
}

func (n *near29) insert(data []byte, pos int) {
	if pos+3 <= len(data) {
		*n.slot(data, pos) = uint32(pos)
	}
}

// parser29 finds the matches of a window.
type parser29 struct {
	opts   options29
	data   []byte
	finder *match.Finder
	// key is how many bytes the chains of the finder go by.
	key    int
	filled int
	state  state29
	near   *near29
	// usesNear tells whether near is for the block.
	usesNear bool
	refiner  refiner29
}

// open makes a new finder for a window whose first start bytes are history.
func (p *parser29) open(data []byte, start int, long bool) {
	reach := p.opts.maxDistance
	p.key = 4
	if long {
		p.key = 6
	}
	p.data = data
	p.finder = match.NewFinderForReach(p.key, min(reach+block29, len(data)), reach)
	p.filled = 0
	p.fill(start)
}

// fill puts the positions before end in the chains.
func (p *parser29) fill(end int) {
	for ; p.filled < end; p.filled++ {
		p.finder.Insert(p.data, p.filled)
	}
}

// best gives the best match at pos among the positions before limit.
func (p *parser29) best(pos, end, limit int) match.Candidate {
	var best match.Candidate
	input, o := p.data, &p.opts
	maxOffset := min(pos, o.maxDistance)
	maxLength := min(end-pos, maxMatch29)
	if o.candidates == 0 || maxOffset == 0 || maxLength < 4 {
		return best
	}
	prefix := binary.LittleEndian.Uint32(input[pos:])
	leastRepeat, leastNear := minChain29, minChain29
	if o.lazy {
		leastNear = 3
		if p.usesNear {
			leastRepeat = 2
		}
	}
	mask := ^uint32(0)
	if p.usesNear {
		mask = 0xffff
	}
	for _, old := range p.state.old {
		offset := int(old)
		if offset == 0 || offset > maxOffset ||
			(binary.LittleEndian.Uint32(input[pos-offset:])^prefix)&mask != 0 {
			continue
		}
		p.state.offer(&best, match.Length(input, pos, offset, maxLength), offset, leastRepeat)
	}
	if best.Length == maxLength {
		return best
	}
	if maxLength >= p.key {
		walk := o.candidates
		if !o.lazy && p.key > minChain29 {
			walk = max(walk/2, 1)
		}
		c := p.finder.FirstBefore(pos, limit)
		for ; c != match.NoPosition && walk != 0; walk-- {
			offset := pos - c
			if offset > maxOffset {
				break
			}
			if input[c+best.Length] == input[pos+best.Length] && binary.LittleEndian.Uint32(input[c:]) == prefix {
				p.state.offer(&best, match.Length(input, pos, offset, maxLength), offset, minChain29)
				if best.Length == maxLength {
					break
				}
			}
			c = p.finder.Previous(c)
		}
	}
	if p.usesNear && best.Length < nearLimit29 {
		if from := *p.near.slot(input, pos); from != noTriple29 && int(from) < pos {
			offset := pos - int(from)
			if offset <= maxOffset && offset <= maxThree29 &&
				(binary.LittleEndian.Uint32(input[from:])^prefix)&0xff_ffff == 0 {
				p.state.offer(&best, match.Length(input, pos, offset, maxLength), offset, leastNear)
			}
		}
	}
	return best
}

// parse gives the tokens of the greedy or the lazy parse of a block.
func (p *parser29) parse(start, end int, looksRandom bool) []token29 {
	data, o := p.data, &p.opts
	tokens := make([]token29, 0, (end-start)/2+16)
	p.state = state29{}
	walksFew := p.key > minChain29
	if o.lazy {
		walksFew = o.walksFew()
	}
	p.usesNear = (walksFew || o.lazy && o.near) && !looksRandom
	if p.usesNear {
		if p.near == nil {
			p.near = new(near29)
		}
		for i := range p.near {
			p.near[i] = noTriple29
		}
		for pos := max(start-maxThree29, 0); pos < start; pos++ {
			p.near.insert(data, pos)
		}
	}
	// The greedy parse only notes where its matches start.
	sparse := !o.lazy && p.key > minChain29
	misses := 0
	var pending match.Candidate
	bestAt := func(int) match.Candidate { return match.Candidate{} }
	pos := start
	if o.lazy {
		bestAt = func(at int) match.Candidate { return p.best(at, end, pos) }
	}
	for pos < end {
		c := pending
		pending = match.Candidate{}
		if c.Length == 0 {
			c = p.best(pos, end, pos)
		}
		if c.Length != 0 {
			misses = 0
			if o.lazy {
				if next, literal := match.Defer(pos, end, 1, c, bestAt); literal {
					tokens = append(tokens, token29{length: uint16(data[pos])})
					if p.usesNear {
						p.near.insert(data, pos)
					}
					pos++
					pending = next
					continue
				}
			}
			tokens = append(tokens, token29{offset: uint32(c.Distance), length: uint16(c.Length)})
			p.state.remember(c.Length, c.Distance)
			if p.usesNear {
				last := pos + c.Length
				if sparse {
					last = pos + 1
				}
				for at := pos; at < last; at++ {
					p.near.insert(data, at)
				}
			}
			pos += c.Length
			continue
		}
		run := 1
		if o.skipAfter != 0 && looksRandom {
			misses++
			run = min(1+misses/o.skipAfter, end-pos)
		}
		for _, b := range data[pos : pos+run] {
			tokens = append(tokens, token29{length: uint16(b)})
			if p.usesNear {
				p.near.insert(data, pos)
			}
			pos++
		}
	}
	return tokens
}

// piece29 is the tokens of a block with a table of its own.
type piece29 struct {
	end int
	// state is the state of the parse where the tokens start.
	state  state29
	tokens []token29
	counts *counts29
}

// counts29 is how often a block uses each symbol, and the bits that follow
// them. The end of the block is not among them.
type counts29 struct {
	freqs [tableCount29]int
	extra int
}

// addMatch counts the symbols of a match.
func (c *counts29) addMatch(m coded29) {
	switch m.kind {
	case again29:
		c.freqs[258]++
	case repeat29:
		c.freqs[259+int(m.index)]++
		c.freqs[lengthTable29+int(m.lengthSlot)]++
		c.extra += int(match.LengthBits[m.lengthSlot])
	case short29:
		c.freqs[263+int(m.index)]++
		c.extra += int(match.ShortBits[m.index])
	case fresh29:
		c.freqs[271+int(m.lengthSlot)]++
		c.freqs[offsetTable29+int(m.offsetSlot)]++
		c.extra += int(match.LengthBits[m.lengthSlot]) + int(match.OffsetBits[m.offsetSlot])
		if m.offsetSlot > 9 {
			c.freqs[lowTable29+int(m.offsetExtra&15)]++
			c.extra -= 4
		}
	}
}

// add counts the tokens of a block that starts with a state.
func (c *counts29) add(tokens []token29, state state29) {
	for _, t := range tokens {
		if t.offset == 0 {
			c.freqs[t.length]++
			continue
		}
		c.addMatch(state.code(int(t.length), int(t.offset)))
		state.remember(int(t.length), int(t.offset))
	}
}

// table gives the code lengths of a block with that many filters.
func (c *counts29) table(filters int) table29 {
	freqs := c.freqs
	freqs[256]++
	freqs[257] += filters
	return tableFor29(&freqs)
}

func tableFor29(freqs *[tableCount29]int) table29 {
	low := false
	for _, f := range freqs[lowTable29:lengthTable29] {
		low = low || f != 0
	}
	if !low {
		freqs[lowTable29] = 1
	}
	var table table29
	out := table[:0]
	for i := range len(alphabets29) - 1 {
		out = match.Lengths(out, freqs[alphabets29[i]:alphabets29[i+1]], match.MaxCodeBits)
	}
	return table
}

// estimate is near what the block costs in bits, without a Huffman code.
func (c *counts29) estimate() int {
	var lengths table29
	sum := 0
	for i := range len(alphabets29) - 1 {
		freqs := c.freqs[alphabets29[i]:alphabets29[i+1]]
		total := 0
		for _, f := range freqs {
			total += f
		}
		for s, f := range freqs {
			if f != 0 {
				n := min(max(bits.Len(uint((total+f-1)/f-1)), 1), 15)
				lengths[alphabets29[i]+s] = uint8(n)
				sum += f * n
			}
		}
	}
	return 4*levelCount29 + levelBits29(&lengths) + sum + c.extra
}

// price is what the block costs in bits with a table of its own.
func (c *counts29) price() int {
	table := c.table(0)
	sum := 0
	for s, f := range c.freqs {
		sum += f * int(table[s])
	}
	return 4*levelCount29 + levelBits29(&table) + sum + c.extra
}

// levelBits29 is what the lengths of a table cost, without the lengths of the
// level code.
func levelBits29(table *table29) int {
	var store [tableCount29]match.LevelToken
	return levelTokenBits29(match.LevelTokens(store[:0], table[:], nil))
}

func levelTokenBits29(tokens []match.LevelToken) int {
	lengths := levelLengths29(tokens)
	n := 0
	for _, t := range tokens {
		n += int(lengths[t.Symbol]) + int(t.Bits)
	}
	return n
}

func levelLengths29(tokens []match.LevelToken) [levelCount29]uint8 {
	var freqs [levelCount29]int
	used := 0
	for _, t := range tokens {
		if freqs[t.Symbol] == 0 {
			used++
		}
		freqs[t.Symbol]++
	}
	var lengths [levelCount29]uint8
	if used <= 1 {
		for s, f := range freqs {
			lengths[s] = uint8(min(f, 1))
		}
		match.FlatLengths(lengths[:])
		return lengths
	}
	match.Lengths(lengths[:0], freqs[:], match.MaxCodeBits)
	return lengths
}

// parseBlock gives the pieces that code the block from start to end.
func (p *parser29) parseBlock(start, end int) []piece29 {
	p.fill(end)
	block := p.data[start:end]
	bytes := match.Counts(block)
	entropy := match.Entropy(&bytes)
	tokens := p.parse(start, end, entropy > randomBits29)
	refines := p.opts.passes != 0 && end > start
	if refines {
		p.refiner.collect(p, start, end)
		tokens, _ = p.refiner.refine(p, start, end, p.opts.passes, tokens, state29{}, state29{})
	}
	counts := new(counts29)
	counts.add(tokens, state29{})
	// Matches that do not pay leave literals only.
	if estimate := counts.estimate(); float64(estimate) > entropy*float64(end-start) {
		literals := new(counts29)
		for s, n := range bytes {
			literals.freqs[s] = int(n)
		}
		if price := literals.price(); estimate > price && price < counts.price() {
			tokens = make([]token29, len(block))
			for i, b := range block {
				tokens[i].length = uint16(b)
			}
			counts = literals
		}
	}
	whole := piece29{end: end, tokens: tokens, counts: counts}
	if !p.opts.split {
		return []piece29{whole}
	}
	pieces := splitBlock29(start, whole)
	if !refines || len(pieces) == 1 {
		return pieces
	}
	// Each piece is parsed once more by its own prices.
	cutBits, parsedBits := 0, 0
	parsed := make([]piece29, 0, len(pieces))
	var state state29
	from := start
	for _, piece := range pieces {
		cutBits += pricedBits29(piece.tokens, piece.state)
		tokens, n := p.refiner.refine(p, from, piece.end, 1, piece.tokens, piece.state, state)
		parsedBits += n
		counts := new(counts29)
		counts.add(tokens, state)
		parsed = append(parsed, piece29{end: piece.end, state: state, tokens: tokens, counts: counts})
		for _, t := range tokens {
			if t.offset != 0 {
				state.remember(int(t.length), int(t.offset))
			}
		}
		from = piece.end
	}
	if parsedBits < cutBits {
		return parsed
	}
	return pieces
}

// codePiece codes a block. levels is the table before it, which the lengths
// of this one can be differences from.
func codePiece29(piece *piece29, filters [][]byte, more bool, levels *table29) []byte {
	table := piece.counts.table(len(filters))
	level := match.LevelTokens(nil, table[:], nil)
	against := match.LevelTokens(nil, table[:], levels[:])
	keep := levelTokenBits29(against) < levelTokenBits29(level)
	if keep {
		level = against
	}
	*levels = table

	w := match.NewBitWriter(make([]byte, 0, len(piece.tokens)+256))
	// The first bit is for PPMd.
	w.WriteBit(false)
	w.WriteBit(keep)
	lengths := levelLengths29(level)
	for _, n := range lengths {
		w.Write(uint64(n), 4)
	}
	var levelStore [levelCount29]match.Code
	levelCodes := match.Codes(levelStore[:0], lengths[:])
	for _, t := range level {
		w.WriteCode(levelCodes[t.Symbol])
		w.Write(uint64(t.Extra), uint(t.Bits))
	}
	var store [tableCount29]match.Code
	codes := store[:0]
	for i := range len(alphabets29) - 1 {
		codes = match.Codes(codes, table[alphabets29[i]:alphabets29[i+1]])
	}
	for _, f := range filters {
		w.WriteCode(codes[257])
		for _, b := range f {
			w.Write(uint64(b), 8)
		}
	}
	state := piece.state
	for _, t := range piece.tokens {
		if t.offset == 0 {
			w.WriteCode(codes[t.length])
			continue
		}
		m := state.code(int(t.length), int(t.offset))
		switch m.kind {
		case again29:
			w.WriteCode(codes[258])
		case repeat29:
			w.WriteCode(codes[259+int(m.index)])
			w.WriteCode(codes[lengthTable29+int(m.lengthSlot)])
			w.Write(uint64(m.lengthExtra), uint(match.LengthBits[m.lengthSlot]))
		case short29:
			w.WriteCode(codes[263+int(m.index)])
			w.Write(uint64(m.offsetExtra), uint(match.ShortBits[m.index]))
		case fresh29:
			w.WriteCode(codes[271+int(m.lengthSlot)])
			w.Write(uint64(m.lengthExtra), uint(match.LengthBits[m.lengthSlot]))
			w.WriteCode(codes[offsetTable29+int(m.offsetSlot)])
			n := uint(match.OffsetBits[m.offsetSlot])
			if m.offsetSlot > 9 {
				w.Write(uint64(m.offsetExtra>>4), n-4)
				w.WriteCode(codes[lowTable29+int(m.offsetExtra&15)])
			} else {
				w.Write(uint64(m.offsetExtra), n)
			}
		}
		state.remember(int(t.length), int(t.offset))
	}
	w.WriteCode(codes[256])
	if more {
		w.WriteBit(true)
	} else {
		// This is the end of the member, and the next one gets a new table.
		w.Write(1, 2)
	}
	return w.Finish()
}

// chooser29 gives the filters of the part of a member that starts at start.
type chooser29 func(part []byte, start int64) ([]filterRange, error)

// input29 is a member that is read a segment at a time.
type input29 struct {
	r    io.Reader
	size int64
	// window is the segment behind the bytes that its matches can reach.
	window []byte
	// choose finds the filters of each segment. If it is nil, records are the
	// filters that were applied to the member before.
	choose  chooser29
	records []record29
}

// segment reads the next bytes of the member from start to end, and gives the
// filters that start there.
func (in *input29) segment(start, end int64, reach int) ([]record29, error) {
	if n := len(in.window) - reach; n > 0 {
		in.window = in.window[:copy(in.window, in.window[n:])]
	}
	kept := len(in.window)
	in.window = grow(in.window, int(end-start))
	fresh := in.window[kept:]
	if _, err := io.ReadFull(in.r, fresh); err != nil {
		return nil, sourceError(err)
	}
	if in.choose == nil {
		return in.records, nil
	}
	chosen, err := in.choose(fresh, start)
	if err != nil {
		return nil, err
	}
	var split []filterRange
	for _, r := range chosen {
		if split, err = splitFilter(split, r); err != nil {
			return nil, err
		}
	}
	return applyFilters(fresh, start, split)
}

// codesDifferences tells whether filters that leave differences cover half of
// the bytes.
func codesDifferences(records []record29, start, end int64) bool {
	covered := int64(0)
	for _, r := range records {
		if r.start >= start && r.start < end && (r.code == codeDelta || r.code == codeAudio || r.code == codeRGB) {
			covered += r.size
		}
	}
	return end > start && covered >= (end-start+1)/2
}

// blocks codes a member in blocks and gives each to out with the position
// after it. levels is the table that the reader holds.
func (p *parser29) blocks(in *input29, blockSize int64, levels *table29, out packedFunc) (bool, error) {
	reach := p.opts.maxDistance
	perSegment := max((int64(reach)*4+blockSize-1)/blockSize, 32)
	filtering := in.choose != nil || in.records != nil
	var declared declared29
	long, first := false, true
	for start := int64(0); start < in.size || first; {
		segment := start
		end := min(start+perSegment*blockSize, in.size)
		records, err := in.segment(start, end, reach)
		if err != nil {
			return false, err
		}
		base := len(in.window) - int(end-start)
		if first {
			long = p.opts.keysLong(in.size+int64(base), codesDifferences(records, start, end))
			first = false
		}
		p.open(in.window, base, long)
		for more := true; more; more = start < end {
			local := base + int(start-segment)
			stop := base + int(min(start+blockSize, end)-segment)
			for _, piece := range p.parseBlock(local, stop) {
				next := segment + int64(piece.end-base)
				var filters [][]byte
				if filtering {
					for i := range records {
						// An empty block takes a filter that starts at it.
						if at := records[i].start; at >= start && at < max(next, start+1) {
							b, err := declared.encode(&records[i], start, int64(max(reach, 1)))
							if err != nil {
								return false, err
							}
							filters = append(filters, b)
						}
					}
				}
				goesOn, err := out(codePiece29(&piece, filters, next < in.size, levels), next)
				if err != nil || !goesOn {
					return false, err
				}
				start = next
			}
		}
	}
	return true, nil
}

// encoder29 codes members of RAR 2.9 to 4.x. Its state goes from a member to
// the next one of a solid archive.
type encoder29 struct {
	parser  parser29
	history []byte
	// levels is the table of the last block.
	levels table29
	// models are the PPMd models that the first member to use one tries.
	models []model29
	ppmd   *ppmd.Model
	size   model29
	// lead comes before the next member, where a reader still waits for the
	// rest of a block.
	lead []byte
	gang *gang.Gang
}

func newEncoder29(o options29, models []model29) *encoder29 {
	return &encoder29{parser: parser29{opts: o}, models: models}
}

// streamLZ codes a member as matches, a segment at a time.
func (e *encoder29) streamLZ(r io.Reader, size int64, choose chooser29, out packedFunc) (bool, error) {
	in := &input29{r: r, size: size, window: e.history, choose: choose}
	return e.codeLZ(in, out)
}

func (e *encoder29) codeLZ(in *input29, out packedFunc) (bool, error) {
	blockSize := int64(block29)
	if in.choose != nil || in.records != nil {
		blockSize = min(blockSize, int64(max(e.parser.opts.maxDistance, 1)))
	}
	levels := e.levels
	in.window = append(make([]byte, 0, len(e.history)+int(min(in.size, 1<<20))), e.history...)
	goesOn, err := e.parser.blocks(in, blockSize, &levels, out)
	if err != nil || !goesOn {
		return false, err
	}
	e.levels = levels
	e.keep(in.window)
	return true, nil
}

// keep takes the end of what was coded as the history of the next member.
func (e *encoder29) keep(b []byte) {
	n := max(len(b)-e.parser.opts.maxDistance, 0)
	e.history = append(e.history[:0], b[n:]...)
}

// remember adds the bytes of a member to the history.
func (e *encoder29) remember(b []byte) {
	reach := e.parser.opts.maxDistance
	b = b[max(len(b)-reach, 0):]
	if n := len(e.history) + len(b) - reach; n > 0 {
		e.history = e.history[:copy(e.history, e.history[n:])]
	}
	e.history = append(e.history, b...)
}
