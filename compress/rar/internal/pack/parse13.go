// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar13/parse.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: the steps of a plan are a slice.

package pack

import (
	"encoding/binary"
	"math/bits"
	"slices"

	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// bit13 is the price of one bit.
	bit13 = 16
	// planSpan13 is how many bytes one plan looks at. Only the steps that
	// start more than a longest match before its end are kept.
	planSpan13 = 1024
	// flagBit13 is the price of a flag bit, which costs itself and about one
	// more bit of the flags byte.
	flagBit13 = 2 * bit13
	// allLengths13 is the longest match of which every length is tried.
	allLengths13 = 48
	// takenWhole13 is the length from which no path starts inside a match.
	takenWhole13 = 64

	unpriced13 = ^uint32(0)

	// stModeDistances is how far back the matches of stmode reach.
	stModeDistances = 0x2000
)

// step13 is a token of the plan and its price.
type step13 struct {
	token token13
	price uint32
}

// plan13 is the steps of the priced parse that are not coded yet.
type plan13 struct {
	// at is the position in the member of the first step.
	at    int64
	steps []step13
	next  int
	// literal and escape are what a literal and the escape of stmode cost
	// when the plan was made.
	literal [256]uint32
	escape  uint32
	// The rest is the memory of the search.
	nodes  []node13
	long   []found13
	prices prices13
}

// found13 is a long match.
type found13 struct {
	length, distance int
}

func (p *plan13) empty() bool {
	return p.next == len(p.steps)
}

func (p *plan13) clear() {
	p.steps, p.next = p.steps[:0], 0
}

// consume moves past the first step, after it is coded.
func (p *plan13) consume() {
	if !p.empty() {
		p.at += int64(p.steps[p.next].token.length)
		p.next++
	}
}

// prices13 is what each token costs, by the tables where a plan starts.
type prices13 struct {
	literal               [256]uint32
	literalFlag, longFlag uint32
	shortDistance         [256]uint32
	longDistance          [256]uint32
	longLength, oldLength [256]uint32
	prefix                [14]uint32
	maxDist3, escape      uint32
}

func price13(n int) uint32 {
	if n <= 0 {
		return unpriced13
	}
	return uint32(n) * bit13
}

func (p *prices13) fill(e *encoder13) {
	book, distances := e.literalBook(), e.distanceBook()
	for place := range 256 {
		p.literal[e.chSet[place]>>8] = price13(book.cost(place))
		p.shortDistance[e.chSetA[place]] = price13(e.books.hf2.cost(place))
		p.longDistance[e.chSetB[place]>>8] = uint32(distances.cost(place)+7) * bit13
		p.longLength[place] = uint32(e.longLengthCost(place)) * bit13
		p.oldLength[place] = price13(e.books.l1.cost(place))
	}
	for code := range p.prefix {
		p.prefix[code] = uint32(e.shortPrefixCost(code)) * bit13
	}
	p.literalFlag = uint32(flagFor(e.nlzb <= e.nhfb).n) * flagBit13
	p.longFlag = uint32(flagFor(e.nlzb > e.nhfb).n) * flagBit13
	p.maxDist3 = e.maxDist3
	p.escape = price13(book.cost(0))
}

// node13 is the cheapest way to a position, and the distances that it
// remembers.
type node13 struct {
	cost uint32
	// step is the token that ends here.
	step                 token13
	oldDist              [4]uint32
	oldDistPtr           uint32
	lastDist, lastLength uint32
}

func addPrice13(a, b uint32) uint32 {
	if s := a + b; s >= a {
		return s
	}
	return unpriced13
}

// relax offers target a way through n.
func (n *node13) relax(target *node13, cost uint32, t token13) {
	cost = addPrice13(n.cost, cost)
	if cost >= target.cost {
		return
	}
	*target = *n
	target.cost, target.step = cost, t
	if t.kind != literal13 && t.kind != repeat13 {
		target.oldDist[target.oldDistPtr] = t.distance
		target.oldDistPtr = (target.oldDistPtr + 1) & 3
		target.lastDist, target.lastLength = t.distance, uint32(t.length)
	}
}

// nextLength13 is the length to try after length: the next one up to
// allLengths13, and then only high. It ends with high+1.
func nextLength13(length, high int) int {
	if length < allLengths13 || length >= high {
		return length + 1
	}
	return high
}

// firstLength13 is the first length to try from low to high.
func firstLength13(low, high int) int {
	if low > allLengths13 && low <= high {
		return high
	}
	return low
}

// plannedStModeStep codes the next step of the plan in stmode, or tells that
// stmode must end because the plan has a match that is worth it.
//
// A match is worth it if the exit and the match cost less than its bytes in
// stmode: a stmode match of three or four bytes and literals for the rest,
// or literals only.
func (e *encoder13) plannedStModeStep(m *member13, data []byte, pos *int) bool {
	plan := &m.plan
	at := int64(m.finder.base) + int64(*pos)
	if plan.at <= at || plan.empty() {
		t, ok := e.plannedStep(m, data, *pos, at)
		if ok {
			literals := func(b []byte) uint32 {
				var sum uint32
				for _, c := range b {
					sum += plan.literal[c]
				}
				return sum
			}
			length := int(t.length)
			asLiterals := literals(data[*pos : *pos+length])
			short := min(length, 4)
			asMatch := unpriced13
			if length >= 3 && t.distance < stModeDistances && int(t.distance) <= *pos {
				asMatch = addPrice13(price13(e.books.hf2.cost(int(t.distance>>5))),
					plan.escape+7*bit13+literals(data[*pos+short:*pos+length]))
			}
			leaving := plan.escape + bit13 + plan.steps[plan.next].price
			if leaving < min(asLiterals, asMatch) {
				return true
			}
			plan.consume()
			if asMatch < asLiterals {
				e.emitStModeMatch(t.distance, short)
				*pos += short
				return false
			}
		} else {
			plan.consume()
		}
	}
	// This is a literal, or a byte of a planned match that was passed over.
	e.emitStModeLiteral(data[*pos])
	*pos++
	return false
}

// emitStModeMatch codes the escape of stmode, and a match of three or four
// bytes.
func (e *encoder13) emitStModeMatch(distance uint32, length int) {
	e.put(e.literalBook(), 0)
	e.bits.Write(uint64(length-3), 2)
	e.put(&e.books.hf2, int(distance>>5))
	e.bits.Write(uint64(distance&0x1f), 5)
}

// plannedStep returns the match that the plan has at pos, which is at in the
// member. It plans again if the plan does not start there. A match that the
// state can no longer code drops the plan and gives a literal.
func (e *encoder13) plannedStep(m *member13, data []byte, pos int, at int64) (token13, bool) {
	plan := &m.plan
	if plan.at != at || plan.empty() {
		plan.at = at
		plan.clear()
		e.makePlan(&m.finder, data, pos, plan)
	}
	t := plan.steps[plan.next].token
	if t.kind == literal13 {
		return token13{}, false
	}
	if !e.canCode(t) {
		plan.clear()
		return token13{}, false
	}
	return t, true
}

func (e *encoder13) canCode(t token13) bool {
	switch t.kind {
	case repeat13:
		return e.lastDist == t.distance && e.lastLength == uint32(t.length)
	case old13:
		return e.oldDist[(e.oldDistPtr-(uint32(t.code)-9))&3] == t.distance &&
			oldLengthCode(int(t.length), t.distance, e.maxDist3) >= 0
	case long13:
		return longLengthCode(int(t.length), t.distance, e.maxDist3) >= 0
	}
	return true
}

// makePlan fills plan with the cheapest parse of the bytes from pos on.
func (e *encoder13) makePlan(f *finder13, data []byte, pos int, plan *plan13) {
	end := min(pos+planSpan13, len(data))
	span := end - pos
	prices := &plan.prices
	prices.fill(e)
	plan.literal, plan.escape = prices.literal, prices.escape
	maxDistance := min(maxLongDistance13, e.opts.maxDistance)
	if cap(plan.nodes) == 0 {
		plan.nodes = make([]node13, planSpan13+1)
	}
	nodes := plan.nodes[:span+1]
	for i := range nodes {
		nodes[i].cost = unpriced13
	}
	nodes[0] = node13{
		oldDist: e.oldDist, oldDistPtr: e.oldDistPtr,
		lastDist: e.lastDist, lastLength: e.lastLength,
	}
	const twoFlags = 2 * flagBit13
	skip := 0
	for i := range span {
		if i < skip {
			continue
		}
		node := &nodes[i]
		p := pos + i
		room := span - i
		node.relax(&nodes[i+1], addPrice13(prices.literalFlag, prices.literal[data[p]]),
			token13{kind: literal13, length: 1})
		if room < 2 {
			continue
		}
		maxLen := min(room, maxMatch13)
		longest := 0

		if node.lastDist != noDistance13 {
			distance, length := int(node.lastDist), int(node.lastLength)
			if distance <= p && length <= room && match.Length(data, p, distance, length) == length {
				node.relax(&nodes[i+length], twoFlags+prices.prefix[9],
					token13{kind: repeat13, length: uint16(length), distance: node.lastDist})
			}
		}

		for code := uint32(10); code <= 13; code++ {
			distance := node.oldDist[(node.oldDistPtr-(code-9))&3]
			if distance == noDistance13 || int(distance) > p {
				continue
			}
			found := match.Length(data, p, int(distance), maxLen)
			if found < 3 {
				continue
			}
			longest = max(longest, found)
			for length := firstLength13(3, found); length <= found; length = nextLength13(length, found) {
				if !oldIsEncodable(length, distance) {
					continue
				}
				lengthCode := oldLengthCode(length, distance, prices.maxDist3)
				if lengthCode < 0 || lengthCode > 255 || prices.oldLength[lengthCode] == unpriced13 {
					continue
				}
				node.relax(&nodes[i+length], twoFlags+prices.prefix[code]+prices.oldLength[lengthCode],
					token13{kind: old13, code: uint8(code), length: uint16(length), distance: distance})
			}
		}

		if p > 0 {
			e.relaxShort(nodes[i:], prices, data, p, min(room, 10))
		}

		plan.long = longCandidates(plan.long[:0], data, p, maxLen, maxDistance, f)
		from := 3
		for _, found := range plan.long {
			t := token13{kind: long13, distance: uint32(found.distance)}
			distanceCost := prices.longDistance[found.distance>>7&0xff]
			for length := firstLength13(from, found.length); length <= found.length; length = nextLength13(length, found.length) {
				if code := longLengthCode(length, t.distance, prices.maxDist3); code >= 0 {
					t.length = uint16(length)
					node.relax(&nodes[i+length], prices.longFlag+prices.longLength[code]+distanceCost, t)
				}
			}
			from = found.length + 1
			longest = max(longest, found.length)
		}
		if longest >= takenWhole13 {
			reached := i + longest
			for nodes[reached].cost == unpriced13 {
				reached--
			}
			skip = reached
		}
	}

	steps := plan.steps[:0]
	for at := span; at > 0; {
		from := at - int(nodes[at].step.length)
		steps = append(steps, step13{nodes[at].step, nodes[at].cost - nodes[from].cost})
		at = from
	}
	slices.Reverse(steps)
	// The end of the span cut the options of a step that starts near it. The
	// next plan takes such a step, unless the member ends there too.
	if end < len(data) {
		starts, keep := 0, 0
		for keep < len(steps) && (starts == 0 || starts+maxMatch13 < span) {
			starts += int(steps[keep].token.length)
			keep++
		}
		steps = steps[:keep]
	}
	plan.steps, plan.next = steps, 0
}

// relaxShort offers the short matches at p, which nodes[0] is for, with the
// cheapest distance for each length.
func (e *encoder13) relaxShort(nodes []node13, prices *prices13, data []byte, p, limit int) {
	var costs [11]uint32
	var distances [11]int
	for i := range costs {
		costs[i] = unpriced13
	}
	// The farthest is first, so that the nearer one wins a tie.
	pairRecurrences(data, p, min(p, 256), func(distance int) {
		found := 2
		for found < limit && data[p+found] == data[p+found-distance] {
			found++
		}
		cost := prices.shortDistance[distance-1]
		for length := 2; length <= found; length++ {
			if cost <= costs[length] {
				costs[length], distances[length] = cost, distance
			}
		}
	})
	for length := 2; length < len(costs); length++ {
		if costs[length] != unpriced13 {
			nodes[0].relax(&nodes[length], 2*flagBit13+prices.prefix[length-2]+costs[length],
				token13{kind: short13, length: uint16(length), distance: uint32(distances[length])})
		}
	}
}

// pairRecurrences calls each with every distance up to reach at which the
// two bytes at pos occur, the farthest first.
func pairRecurrences(data []byte, pos, reach int, each func(int)) {
	const ones, highs = 0x0101010101010101, 0x8080808080808080
	first, second := data[pos], data[pos+1]
	firsts, seconds := ones*uint64(first), ones*uint64(second)
	at := pos - reach
	for ; at+8 <= pos; at += 8 {
		// A byte of differ is zero where both bytes match. The test for a
		// zero byte can also mark the byte above one.
		differ := binary.LittleEndian.Uint64(data[at:]) ^ firsts |
			binary.LittleEndian.Uint64(data[at+1:]) ^ seconds
		for zeros := (differ - ones) &^ differ & highs; zeros != 0; zeros &= zeros - 1 {
			start := at + bits.TrailingZeros64(zeros)>>3
			if data[start] == first && data[start+1] == second {
				each(pos - start)
			}
		}
	}
	for ; at < pos; at++ {
		if data[at] == first && data[at+1] == second {
			each(pos - at)
		}
	}
}

// longCandidates appends the long matches at pos whose lengths grow, the
// nearest one for each length.
func longCandidates(out []found13, data []byte, pos, maxLen, maxDistance int, f *finder13) []found13 {
	if pos == 0 || pos+2 >= len(data) {
		return out
	}
	maxDistance = min(pos, maxDistance)
	best, checked := 0, 0
	at, link := f.next(f.first(data, pos), pos)
	for ; at >= 0; at, link = f.next(link, pos) {
		distance := pos - at
		if distance > maxDistance {
			break
		}
		if distance > 256 {
			if checked >= maxCandidates13 {
				break
			}
			checked++
		}
		if best == 0 || data[at+best] == data[pos+best] {
			found := match.Length(data, pos, distance, maxLen)
			if found > best && found >= minLong13(distance) {
				out = append(out, found13{found, distance})
				best = found
				if found == maxLen {
					break
				}
			}
		}
	}
	return out
}
