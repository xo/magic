// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar29/optimal_parse.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: the memory of the search stays for the next block.

package pack

import (
	"encoding/binary"
	"slices"

	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// maxFound29 is the most matches that a position keeps, the longest ones.
	maxFound29 = 16
	// absentBits29 is the price of a symbol that has no code.
	absentBits29 = 8
	// noCost29 marks a match that has no code, and a position without a way.
	noCost29 = ^uint32(0)
)

// refiner29 finds the cheapest parse of a block.
type refiner29 struct {
	// start is where the block of the matches starts.
	start  int
	counts []uint8
	runs   []match.Found
	nodes  []node29
	pairs  []uint32
	prices prices29
}

// node29 is the cheapest way to a position, with the token that ends there.
type node29 struct {
	cost   uint32
	offset uint32
	length uint16
	state  state29
}

// collect finds the matches of the block from start to end. They do not depend
// on prices.
func (r *refiner29) collect(p *parser29, start, end int) {
	r.start, r.counts, r.runs = start, r.counts[:0], r.runs[:0]
	data, o := p.data, &p.opts
	committed := start
	for pos := start; pos < end; pos++ {
		before := len(r.runs)
		limit := min(end-pos, maxMatch29)
		maxOffset := min(pos, o.maxDistance)
		if pos >= committed && limit >= 4 && o.candidates != 0 {
			best := 3
			c := p.finder.FirstBefore(pos, pos)
			for left := o.candidates; c != match.NoPosition && left != 0; left-- {
				offset := pos - c
				if offset > maxOffset {
					break
				}
				if data[c+best] == data[pos+best] {
					if length := match.Length(data, pos, offset, limit); length > best {
						best = length
						r.runs = append(r.runs, match.NewFound(length, offset))
						if length == limit {
							break
						}
					}
				}
				c = p.finder.Previous(c)
			}
			if best >= limit && len(r.runs) > before {
				committed = pos + best
			}
		}
		if n := len(r.runs) - before - maxFound29; n > 0 {
			r.runs = append(r.runs[:before], r.runs[before+n:]...)
		}
		r.counts = append(r.counts, uint8(len(r.runs)-before))
	}
}

// refine parses the bytes from start to end again, up to passes times, and
// gives the cheapest tokens and their price in bits. The first prices come
// from tokens, which were parsed with the state parsedFrom. They stay if they
// have codes from state and nothing is cheaper.
func (r *refiner29) refine(p *parser29, start, end, passes int, tokens []token29, parsedFrom, state state29) ([]token29, int) {
	skip := start - r.start
	runs := r.runs
	for _, n := range r.counts[:skip] {
		runs = runs[n:]
	}
	counts := r.counts[skip:]
	best, bestBits := tokens, int(^uint(0)>>1)
	table, _ := tableForTokens29(tokens, parsedFrom)
	if t, ok := tableForTokens29(tokens, state); ok {
		table = t
		bestBits = r.blockBits(tokens, &table, state)
	}
	for range passes {
		r.prices.fill(&table)
		next := r.shortestPath(p, start, end, counts, runs, state)
		nextTable, _ := tableForTokens29(next, state)
		n := r.blockBits(next, &nextTable, state)
		if n >= bestBits {
			break
		}
		best, table, bestBits = next, nextTable, n
	}
	return best, bestBits
}

// tableForTokens29 gives the table of a block, or false if a token has no code
// from the state.
func tableForTokens29(tokens []token29, state state29) (table29, bool) {
	var c counts29
	at := state
	for _, t := range tokens {
		if t.offset == 0 {
			c.freqs[t.length]++
			continue
		}
		m := at.code(int(t.length), int(t.offset))
		if m.kind == noCode29 {
			return table29{}, false
		}
		c.addMatch(m)
		at.remember(int(t.length), int(t.offset))
	}
	return c.table(0), true
}

// pricedBits29 is what the tokens cost as a block with a table of its own.
func pricedBits29(tokens []token29, state state29) int {
	table, _ := tableForTokens29(tokens, state)
	var r refiner29
	return r.blockBits(tokens, &table, state)
}

// blockBits is what a block costs with a table, without its end.
func (r *refiner29) blockBits(tokens []token29, table *table29, state state29) int {
	var c counts29
	c.add(tokens, state)
	sum := 4*levelCount29 + levelBits29(table) + c.extra
	for s, f := range c.freqs {
		if n := int(table[s]); n != 0 {
			sum += f * n
		} else {
			sum += f * absentBits29
		}
	}
	return sum
}

// prices29 is the bits of each symbol by the table of a block.
type prices29 struct {
	main    [mainCount29]uint32
	offsets [offsetCount29]uint32
	low     [16]uint32
	// repeats is the price of the length of an old match, and fresh of the
	// length of a new one, with their extra bits.
	repeats [maxRepeat29 + 1]uint32
	fresh   [maxMatch29 + 1]uint32
}

func (p *prices29) fill(table *table29) {
	price := func(n uint8) uint32 {
		if n == 0 {
			return absentBits29
		}
		return uint32(n)
	}
	for s := range p.main {
		p.main[s] = price(table[s])
	}
	for s := range p.offsets {
		p.offsets[s] = price(table[offsetTable29+s]) + uint32(match.OffsetBits[s])
		if s > 9 {
			p.offsets[s] -= 4
		}
	}
	for s := range p.low {
		p.low[s] = price(table[lowTable29+s])
	}
	for n := 2; n < len(p.repeats); n++ {
		slot, _ := match.LengthSlot(n - 2)
		p.repeats[n] = price(table[lengthTable29+slot]) + uint32(match.LengthBits[slot])
	}
	for n := 3; n < len(p.fresh); n++ {
		slot, _ := match.LengthSlot(n - 3)
		p.fresh[n] = price(table[271+slot]) + uint32(match.LengthBits[slot])
	}
}

// offsetPrices29 is what a match at one offset costs, by its length.
type offsetPrices29 struct {
	prices *prices29
	offset int
	// last is the length that is the last match again, or 0.
	last int
	// repeat is the price of an old offset, or noCost29.
	repeat     uint32
	adjustment int
	fresh      uint32
}

func (p *prices29) at(state *state29, offset int) offsetPrices29 {
	o := offsetPrices29{prices: p, offset: offset, repeat: noCost29, adjustment: freshAdjustment20(offset)}
	if uint32(offset) == state.lastOffset {
		o.last = int(state.lastLength)
	}
	for i, old := range state.old {
		if old == uint32(offset) {
			o.repeat = p.main[259+i]
			break
		}
	}
	slot, extra := match.OffsetSlot(offset - 1)
	o.fresh = p.offsets[slot]
	if slot > 9 {
		o.fresh += p.low[extra&15]
	}
	return o
}

// of gives the price of a length, or noCost29.
func (o *offsetPrices29) of(length int) uint32 {
	switch {
	case length == o.last:
		return o.prices.main[258]
	case o.repeat != noCost29 && length <= maxRepeat29:
		return o.repeat + o.prices.repeats[length]
	case length == 2:
		if o.offset > 256 {
			return noCost29
		}
		slot, _ := match.ShortSlot(o.offset - 1)
		return o.prices.main[263+slot] + uint32(match.ShortBits[slot])
	}
	n := length - o.adjustment
	if n < 3 {
		return noCost29
	}
	return o.prices.fresh[n] + o.fresh
}

// relax offers the node of the position after a match a way through here. It
// tells whether the match has a code.
func relax29(nodes []node29, length int, here *node29, o *offsetPrices29) bool {
	price := o.of(length)
	if price == noCost29 {
		return false
	}
	node := &nodes[length]
	if cost := here.cost + price; cost < node.cost {
		node.cost, node.offset, node.length = cost, uint32(o.offset), uint16(length)
		node.state = here.state
		node.state.remember(length, o.offset)
	}
	return true
}

// lengthEnds29 is the longest length of each slot, from the least one on. The
// lengths of a slot cost the same, so only these are tried.
var lengthEnds29 = func() (ends [lengthCount]int) {
	for s := range ends {
		ends[s] = match.LengthBases[s] + 1<<match.LengthBits[s] - 1
	}
	return ends
}()

// shortestPath gives the cheapest parse by the prices.
func (r *refiner29) shortestPath(p *parser29, start, end int, counts []uint8, runs []match.Found, state state29) []token29 {
	data, prices := p.data, &r.prices
	span := end - start
	if cap(r.nodes) < span+1 {
		r.nodes = make([]node29, max(span, block29)+1)
	}
	nodes := r.nodes[:span+1]
	for i := range nodes {
		nodes[i].cost = noCost29
	}
	nodes[0].cost, nodes[0].state = 0, state
	if r.pairs == nil {
		r.pairs = make([]uint32, 1<<16)
	}
	pairs := r.pairs
	for i := range pairs {
		pairs[i] = noCost29
	}
	for pos := max(start-256, 0); pos < start; pos++ {
		pairs[binary.LittleEndian.Uint16(data[pos:])] = uint32(pos)
	}

	committed := 0
	for index := range span {
		pos := start + index
		found := runs[:counts[index]]
		runs = runs[counts[index]:]
		nearest := noCost29
		if pos+1 < len(data) {
			slot := &pairs[binary.LittleEndian.Uint16(data[pos:])]
			nearest, *slot = *slot, uint32(pos)
		}
		here := &nodes[index]
		if index < committed || here.cost == noCost29 {
			continue
		}
		limit := min(end-pos, maxMatch29)
		maxOffset := min(pos, p.opts.maxDistance)
		ahead := nodes[index:]

		if cost := here.cost + prices.main[data[pos]]; cost < ahead[1].cost {
			ahead[1] = node29{cost: cost, length: 1, state: here.state}
		}
		if limit < 2 {
			continue
		}
		longest := 0
		for i, old := range here.state.old {
			offset := int(old)
			if offset == 0 || offset > maxOffset || slices.Contains(here.state.old[:i], old) {
				continue
			}
			reach := match.Length(data, pos, offset, limit)
			if reach < 2 {
				continue
			}
			at := prices.at(&here.state, offset)
			for _, widest := range lengthEnds29 {
				length := widest + 2
				if length > reach {
					break
				}
				if relax29(ahead, length, here, &at) {
					longest = max(longest, length)
				}
			}
			if relax29(ahead, reach, here, &at) {
				longest = max(longest, reach)
			}
			if at.last != 0 && at.last <= reach {
				relax29(ahead, at.last, here, &at)
				longest = max(longest, at.last)
			}
		}

		if nearest != noCost29 {
			if offset := pos - int(nearest); offset <= 256 && offset <= maxOffset {
				at := prices.at(&here.state, offset)
				relax29(ahead, 2, here, &at)
			}
		}

		covered := 2
		for _, f := range found {
			reach := min(f.Length(), limit)
			at := prices.at(&here.state, f.Distance())
			for _, widest := range lengthEnds29 {
				length := widest + 3 + at.adjustment
				if length > reach {
					break
				}
				if length > covered && relax29(ahead, length, here, &at) {
					longest = max(longest, length)
				}
			}
			if reach > covered {
				if relax29(ahead, reach, here, &at) {
					longest = max(longest, reach)
				}
				covered = reach
			}
		}
		if longest >= limit {
			committed = index + longest
		}
	}

	var tokens []token29
	for at := span; at > 0; at -= int(nodes[at].length) {
		tokens = append(tokens, token29{offset: nodes[at].offset, length: nodes[at].length})
		if nodes[at].offset == 0 {
			tokens[len(tokens)-1].length = uint16(data[start+at-1])
		}
	}
	slices.Reverse(tokens)
	return tokens
}
