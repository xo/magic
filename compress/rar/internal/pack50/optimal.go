// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the optimal parse of src/codec/rar50/encoder.rs and
// encoder/seed.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"encoding/binary"
	"slices"

	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// unreached is the price of a position that no path has reached.
	unreached = (1<<31 - 1) >> 1
	// unusedCost is the price of a symbol that the last pass did not use.
	unusedCost = 15
	// stateRing is the number of positions whose memory of distances is kept.
	// It is more than the longest match.
	stateRing = 8192
	// knownEnd is the length of the shortest match whose end is remembered.
	knownEnd = 16
	// seedMargin is how many bytes farther a match must reach to be worth
	// another distance, or a literal before it.
	seedMargin = 2
)

// prices holds what the symbols cost under the codes of the last pass.
type prices struct {
	literals [256]int32
	again    int32
	repeats  [4]int32
	// newLengths and repeatLengths are the costs of each encoded length.
	newLengths    [maxMatch + 1]uint8
	repeatLengths [maxMatch + 1]uint8
	// dists is the cost of each slot of distances, without the low four bits
	// of a slot that has them in the align table.
	dists  [distSymbols70]int32
	aligns [alignSymbols]int32
}

func codeCost(n uint8) int32 {
	if n == 0 {
		return unusedCost
	}
	return int32(n)
}

func (p *prices) set(t *tables, v7 bool) {
	for i := range p.literals {
		p.literals[i] = codeCost(t.main[i])
	}
	p.again = codeCost(t.main[symAgain])
	for i := range p.repeats {
		p.repeats[i] = codeCost(t.main[symRepeat+i])
	}
	for n := 2; n <= maxMatch; {
		slot, _ := lengthSlot(n)
		width := lengthWidth(slot)
		a := uint8(codeCost(t.main[symNew+slot])) + uint8(width)
		b := uint8(codeCost(t.length[slot])) + uint8(width)
		for end := min(n+1<<width, maxMatch+1); n < end; n++ {
			p.newLengths[n], p.repeatLengths[n] = a, b
		}
	}
	for slot := range p.dists {
		if slot >= distSymbols(v7) {
			p.dists[slot] = unreached
			continue
		}
		width := distWidth(slot)
		if width >= 4 {
			width -= 4
		}
		p.dists[slot] = codeCost(t.dist[slot]) + int32(width)
	}
	for i := range p.aligns {
		p.aligns[i] = codeCost(t.align[i])
	}
}

// dist gives the cost of a new distance, or unreached.
func (p *prices) dist(d int) int32 {
	slot, extra := distSlot(d)
	cost := p.dists[slot]
	if cost != unreached && slot >= 10 {
		cost += p.aligns[extra&15]
	}
	return cost
}

// optimal is the memory of the optimal parse of a block.
type optimal struct {
	found  found
	prices prices
	shorts shorts
	// price is the price of the cheapest path to each position, and arrive is
	// the token that ends this path.
	price  []int32
	arrive []token
	// states holds what the paths to the latest positions remember.
	states             [stateRing]recent
	tokens, next, best []token
}

// parseBlock gives the tokens of the block from start to end, whose matches are
// in o.found. It prices the tokens of each pass with the codes of the one
// before it.
func (o *optimal) parseBlock(combined []byte, start, end int, p *parse, records []record, v7 bool) []token {
	if len(o.found.runs) == 0 {
		// A block with no match of four bytes is noise, where the shorter
		// ones do not pay.
		o.tokens = o.tokens[:0]
		for _, b := range combined[start:end] {
			o.tokens = append(o.tokens, literal(b))
		}
		return o.tokens
	}
	o.seed(combined, start, end, p)
	codes, n := measure(o.tokens, records, v7)
	bestBits := n + codes.tableBits(v7)
	keptBest := false
	for range max(p.passes, 1) - 1 {
		o.prices.set(&codes, v7)
		o.reprice(combined, start, end, p)
		if slices.Equal(o.next, o.tokens) {
			break
		}
		nextCodes, n := measure(o.next, records, v7)
		n += nextCodes.tableBits(v7)
		converged := codes == nextCodes
		codes = nextCodes
		if n < bestBits {
			bestBits = n
			keptBest = false
		} else if !keptBest {
			o.tokens, o.best = o.best, o.tokens
			keptBest = true
		}
		o.tokens, o.next = o.next, o.tokens
		if converged {
			// The next pass would give the same tokens again.
			break
		}
	}
	if keptBest {
		return o.best
	}
	return o.tokens
}

// longest gives the longest match that was found at pos, or a length of 0 if
// its distance is not worth its length. at is the start of the block.
func (f *found) longest(pos, at, room int) (length, dist int) {
	i := pos - at
	first, end := f.starts[i], f.starts[i+1]
	if first == end {
		return 0, 0
	}
	run := f.runs[end-1]
	length = min(int(run.Length), room)
	least := 4
	if run.Distance > threeReach {
		least++
	}
	if length < least {
		return 0, 0
	}
	return length, int(run.Distance)
}

// goesTo gives how far a match of length at dist gets, if it goes on past
// differing bytes that are not the same.
func goesTo(combined []byte, pos, length, dist, differing, maxDist, room int) int {
	if dist < 1 || dist > maxDist {
		return length
	}
	for ; differing > 0 && length+1 < room; differing-- {
		length++
		length += match.Length(combined, pos+length, dist, room-length)
	}
	return length
}

// seed puts the first tokens of a block in o.tokens. It takes the longest match
// at each position, unless the next position has a longer one. Only the codes
// of these tokens matter, for the prices of the next pass.
func (o *optimal) seed(combined []byte, start, end int, p *parse) {
	withShorts := end-start >= shortBlock
	shortest := 4
	if withShorts {
		o.shorts.reset(combined, start)
		shortest = 2
	}
	tokens := o.tokens[:0]
	var r recent
	for pos := start; pos < end; {
		length, dist := 0, 0
		if room := min(end-pos, maxMatch); room >= 4 {
			maxDist := min(pos, p.reach)
			last := int(r.reps[0])
			// goes tells whether a match elsewhere gets past what the last
			// distance has after one literal.
			goes := func(n int) bool {
				return n+seedMargin >= goesTo(combined, pos, 0, last, 1, maxDist, room)
			}
			taken := false
			if n, d, ok := longestRepeat(combined, pos, &r, maxDist, room); ok &&
				n >= shortest && (d == last || goes(n)) {
				length, dist, taken = n, d, true
			}
			kept, at := 0, last
			if taken {
				kept, at = length, dist
			}
			if n, d := o.found.longest(pos, start, room); n != 0 &&
				goesTo(combined, pos, n, d, 1, maxDist, room) >
					goesTo(combined, pos, kept, at, 2, maxDist, room)+seedMargin {
				if m, _ := o.found.longest(pos+1, start, min(end-pos-1, maxMatch)); m > n {
					length = 0
				} else {
					length, dist = n, d
				}
			} else if !taken && withShorts {
				if n, d := o.shorts.near(combined, pos, maxDist); n != 0 && goes(n) {
					length, dist = n, d
				}
			}
		}
		if length == 0 {
			tokens = append(tokens, literal(combined[pos]))
			pos++
			continue
		}
		tokens = append(tokens, matchToken(length, dist))
		r.remember(uint32(length), uint32(dist))
		pos += length
	}
	o.tokens = tokens
}

// reprice puts the tokens of the cheapest path through a block in o.next.
func (o *optimal) reprice(combined []byte, start, end int, p *parse) {
	span := end - start
	if cap(o.price) < span+1 {
		o.price = make([]int32, span+1)
		o.arrive = make([]token, span+1)
	}
	o.price, o.arrive = o.price[:span+1], o.arrive[:span+1]
	for i := range o.price {
		o.price[i] = unreached
	}
	clear(o.arrive)
	o.price[0] = 0
	o.price1(combined, start, end, p)
	tokens := o.next[:0]
	for i := span; i > 0; {
		k := o.arrive[i]
		if k == 0 {
			tokens = append(tokens, literal(combined[start+i-1]))
			i--
			continue
		}
		tokens = append(tokens, k)
		i -= k.length()
	}
	slices.Reverse(tokens)
	o.next = tokens
}

// offer makes the lengths from first on an offer at the distance dist. costs
// holds the cost of each of them, and price and arrive are those of the
// positions where they end. Only a lower price takes a position, so the first
// offer of a price keeps it.
func offer(base int32, costs []uint8, price []int32, arrive []token, first, dist int) {
	price = price[:len(costs)]
	arrive = arrive[:len(costs)]
	k := matchToken(first, dist)
	for i, cost := range costs {
		if n := base + int32(cost); n < price[i] {
			price[i] = n
			arrive[i] = k + token(i)
		}
	}
}

// offerRepeat is offer for the lengths from 4 to last at a remembered distance.
// A length that is the last one of the reader, which again gives, has a symbol
// of its own. again is 0 if there is none.
func (o *optimal) offerRepeat(here int32, slot, i, first, last, dist, again int) {
	base := here + o.prices.repeats[slot]
	costs := &o.prices.repeatLengths
	if again < first || again > last {
		offer(base, costs[first:last+1], o.price[i+first:], o.arrive[i+first:], first, dist)
		return
	}
	offer(base, costs[first:again], o.price[i+first:], o.arrive[i+first:], first, dist)
	if n := here + o.prices.again; n < o.price[i+again] {
		o.price[i+again] = n
		o.arrive[i+again] = matchToken(again, dist)
	}
	if again < last {
		offer(base, costs[again+1:last+1], o.price[i+again+1:], o.arrive[i+again+1:], again+1, dist)
	}
}

// offerShort offers a match of two or three bytes at i. Bit n of repeats says
// that the remembered distance n has it, and fresh is another distance that has
// it, or 0.
func (o *optimal) offerShort(here int32, i, length int, repeats uint, fresh int, r *recent) {
	if repeats == 0 && fresh == 0 {
		return
	}
	best, dist := int32(unreached), 0
	first := 0
	again := repeats&1 != 0 && int(r.last) == length
	if again {
		first = 1
	}
	cost := int32(unreached)
	for s := first; s < 4; s++ {
		if repeats>>s&1 != 0 && o.prices.repeats[s] < cost {
			cost, dist = o.prices.repeats[s], int(r.reps[s])
		}
	}
	if cost != unreached {
		best = cost + int32(o.prices.repeatLengths[length])
	}
	if again && o.prices.again <= best {
		best, dist = o.prices.again, int(r.reps[0])
	}
	if fresh != 0 && r.slot(uint32(fresh)) < 0 {
		n := o.prices.dist(fresh) + int32(o.prices.newLengths[length-lengthBonus(fresh)])
		if n < best {
			best, dist = n, fresh
		}
	}
	if here+best < o.price[i+length] {
		o.price[i+length] = here + best
		o.arrive[i+length] = matchToken(length, dist)
	}
}

// price1 prices every path through a block. A match of the nice length or more
// is taken, and the positions inside it are not priced.
func (o *optimal) price1(combined []byte, start, end int, p *parse) {
	span, nice := end-start, p.niceLength()
	price, arrive := o.price, o.arrive
	f, cost := &o.found, &o.prices
	o.shorts.reset(combined, start)
	// Up to landedUntil, a match of the collector can go on past what this
	// parse took of it. commit is the next one to look at.
	landedUntil, commit := 0, 0
	// The match at knownDist ends at knownEndAt, from each position before it.
	knownDist, knownEndAt := 0, 0
	o.states[0] = recent{}
	for i := 0; i < span; {
		pos := start + i
		// The path that won this position settles what it remembers.
		k := arrive[i]
		length := k.length()
		state := &o.states[i&(stateRing-1)]
		if k == 0 {
			if i != 0 {
				*state = o.states[(i-1)&(stateRing-1)]
			}
		} else {
			*state = o.states[(i-length)&(stateRing-1)]
			state.remember(uint32(length), uint32(k>>tokenLengthBits))
		}
		here := price[i]
		if n := here + cost.literals[combined[pos]]; n < price[i+1] {
			price[i+1] = n
			arrive[i+1] = 0
		}
		maxDist := min(pos, p.reach)
		room := min(end-pos, maxMatch)
		if maxDist == 0 || room < 4 {
			i++
			continue
		}
		word := binary.LittleEndian.Uint32(combined[pos:])
		var two, three uint
		var lengths [4]int
		farthest := 0
		for s, v := range state.reps {
			d := int(v)
			if d == 0 || d > maxDist {
				continue
			}
			x := binary.LittleEndian.Uint32(combined[pos-d:]) ^ word
			if x&0xffff != 0 {
				continue
			}
			two |= 1 << s
			if x&0xffffff != 0 {
				continue
			}
			three |= 1 << s
			if x != 0 {
				continue
			}
			n := 0
			if d == knownDist && pos < knownEndAt {
				n = min(knownEndAt-pos, room)
			} else {
				n = 4 + match.Length(combined, pos+4, d, room-4)
				if n >= knownEnd && (n < room || pos+n == end) {
					knownDist, knownEndAt = d, pos+n
				}
			}
			lengths[s] = n
			farthest = max(farthest, n)
		}
		nearTwo, nearThree := o.shorts.at(combined, pos, word, maxDist)
		runs := f.runs[f.starts[i]:f.starts[i+1]]
		var tail [1]match.Run
		if len(runs) == 0 && i < landedUntil {
			for commit < len(f.commits) && f.commits[commit].End <= pos {
				commit++
			}
			if commit < len(f.commits) {
				if run, ok := f.commits[commit].Tail(pos); ok {
					tail[0] = run
					runs = tail[:]
				}
			}
		}
		longest := 0
		if len(runs) != 0 {
			longest = min(int(runs[len(runs)-1].Length), room)
			farthest = max(farthest, longest)
		}
		if farthest < nice {
			o.offerShort(here, i, 2, two, nearTwo, state)
			o.offerShort(here, i, 3, three, nearThree, state)
		}
		if farthest < 4 {
			i++
			continue
		}
		if farthest >= nice {
			o.take(here, i, farthest, runs, &lengths, state)
			i += farthest
			landedUntil = i + maxMatch
			continue
		}
		for s, n := range lengths {
			if n == 0 {
				continue
			}
			again := 0
			if s == 0 {
				again = int(state.last)
			}
			o.offerRepeat(here, s, i, 4, n, int(state.reps[s]), again)
		}
		first := 4
		for _, run := range runs {
			n, d := min(int(run.Length), longest), int(run.Distance)
			// A remembered distance has offered these lengths already.
			if state.slot(run.Distance) < 0 {
				if base := cost.dist(d); base != unreached {
					bonus := lengthBonus(d)
					if a := max(first, bonus+2); a <= n {
						offer(here+base, cost.newLengths[a-bonus:n-bonus+1], price[i+a:], arrive[i+a:], a, d)
					}
				}
			}
			first = n + 1
		}
		i++
	}
}

// take offers only the end of the match that the parse takes.
func (o *optimal) take(here int32, i, reach int, runs []match.Run, lengths *[4]int, state *recent) {
	put := func(d int) {
		n := int32(0)
		if s := state.slot(uint32(d)); s >= 0 {
			if s == 0 && int(state.last) == reach {
				n = o.prices.again
			} else {
				n = o.prices.repeats[s] + int32(o.prices.repeatLengths[reach])
			}
		} else {
			if n = o.prices.dist(d); n == unreached {
				return
			}
			n += int32(o.prices.newLengths[reach-lengthBonus(d)])
		}
		if here+n < o.price[i+reach] {
			o.price[i+reach] = here + n
			o.arrive[i+reach] = matchToken(reach, d)
		}
	}
	for s, n := range lengths {
		if n == reach {
			put(int(state.reps[s]))
		}
	}
	for _, run := range runs {
		if int(run.Length) >= reach {
			put(int(run.Distance))
			break
		}
	}
}
