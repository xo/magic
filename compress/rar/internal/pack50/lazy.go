// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the lazy and the greedy parse of
// src/codec/rar50/encoder.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"encoding/binary"

	"github.com/xo/magic/compress/rar/internal/match"
)

const (
	// greedyLeast is the score that a match of the greedy parse must beat. A
	// match of four bytes at a high cost stays as literals.
	greedyLeast = 48
	// greedyMissShift makes the greedy parse step over one more literal for
	// each run of 128 positions without a match.
	greedyMissShift = 7
	// greedyShortMisses is the number of misses in a row after which the
	// greedy parse does not look for matches of two or three bytes.
	greedyShortMisses = 32
)

// guessCost gives the bits that a match probably costs. ok is false if the
// format cannot code it.
func guessCost(r *recent, length, dist int) (cost int, ok bool) {
	if at := r.slot(uint32(dist)); at >= 0 {
		if at == 0 && uint32(length) == r.last {
			return 2, true
		}
		slot, _ := lengthSlot(length)
		return 5 + lengthWidth(slot), true
	}
	length -= lengthBonus(dist)
	if length < 2 {
		return 0, false
	}
	slot, _ := lengthSlot(length)
	at, _ := distSlot(dist)
	return 10 + lengthWidth(slot) + distWidth(at), true
}

// consider puts a match in best if it is better.
func consider(best *match.Candidate, r *recent, length, dist int) {
	if length < 4 {
		return
	}
	if cost, ok := guessCost(r, length, dist); ok {
		match.Candidate{Length: length, Distance: dist, Score: length*16 - cost}.Offer(best)
	}
}

// bestMatch gives the best match at pos, which has a length of 0 if there is
// none. It looks at the remembered distances, and with chain at the links too.
func bestMatch(input []byte, pos, end int, links *match.Links, p *parse, r *recent, chain bool) match.Candidate {
	var best match.Candidate
	maxDist, room := min(pos, p.reach), min(end-pos, maxMatch)
	if p.cut == 0 || maxDist == 0 || room < 4 {
		return best
	}
	nice := p.niceLength()
	for _, d := range r.reps {
		if d != 0 {
			consider(&best, r, match.Length(input, pos, int(d), room), int(d))
		}
	}
	if best.Length == room || best.Length >= nice || !chain {
		return best
	}
	// A candidate that is farther back is only better if it is longer. The
	// last four bytes of what that takes are compared first.
	probe := max(best.Length-3, 0)
	wanted := binary.LittleEndian.Uint32(input[pos+probe:])
	c := pos
	for range p.cut {
		step := links.Back(c)
		c -= step
		if step == 0 || pos-c > maxDist {
			break
		}
		if binary.LittleEndian.Uint32(input[c+probe:]) != wanted {
			continue
		}
		consider(&best, r, match.Length(input, pos, pos-c, room), pos-c)
		if best.Length == room || best.Length >= nice {
			break
		}
		probe = max(best.Length-3, 0)
		wanted = binary.LittleEndian.Uint32(input[pos+probe:])
	}
	return best
}

// shortMatch gives a match of two or three bytes for a position without a
// longer one, or a length of 0.
func (c *coder) shortMatch(input []byte, pos, end int, r *recent, maxDist int, fresh bool) (length, dist int) {
	room := end - pos
	if room < 4 {
		return 0, 0
	}
	if n, d, ok := longestRepeat(input, pos, r, maxDist, room); ok && n >= 2 {
		return n, d
	}
	if fresh {
		return c.opt.shorts.near(input, pos, maxDist)
	}
	return 0, 0
}

// lazy gives the tokens of a block. It takes a match unless one of the next
// positions has a better one.
func (c *coder) lazy(input []byte, start, end int, links *match.Links) []token {
	p := &c.parse
	tokens := c.opt.tokens[:0]
	withShorts := end-start >= shortBlock && p.cut != 0
	if withShorts {
		c.opt.shorts.reset(input, start)
	}
	var r recent
	c.noise.Reset(start)
	// The noise tells only where the links are not searched.
	at := func(pos int) match.Candidate {
		return bestMatch(input, pos, end, links, p, &r, !c.noise.Skips(input, pos))
	}
	var pending match.Candidate
	for pos := start; pos < end; {
		chain := true
		best := pending
		pending = match.Candidate{}
		if best.Length == 0 {
			chain = !c.noise.Skips(input, pos)
			best = bestMatch(input, pos, end, links, p, &r, chain)
		}
		length, dist := best.Length, best.Distance
		if length != 0 {
			if p.lazy {
				if next, ok := match.Defer(pos, end, p.lookahead, best, at); ok {
					tokens = append(tokens, literal(input[pos]))
					pos++
					pending = next
					continue
				}
			}
		} else if chain && withShorts {
			length, dist = c.shortMatch(input, pos, end, &r, min(pos, p.reach), true)
		}
		if length == 0 {
			tokens = append(tokens, literal(input[pos]))
			pos++
			continue
		}
		tokens = append(tokens, matchToken(length, dist))
		r.remember(uint32(length), uint32(dist))
		pos += length
	}
	c.opt.tokens = tokens
	return tokens
}

// greedy gives the tokens of a block. It takes the best match at each position.
func (c *coder) greedy(input []byte, start, end int, links *match.Links) []token {
	p := &c.parse
	tokens := c.opt.tokens[:0]
	withShorts := end-start >= shortBlock && p.cut != 0
	var r recent
	misses := 0
	searchable := min(end, len(input)-3)
	for pos := start; pos < end; {
		if pos >= searchable || end-pos < 4 {
			tokens = append(tokens, literal(input[pos]))
			pos++
			continue
		}
		room, maxDist := min(end-pos, maxMatch), min(pos, p.reach)
		here := binary.LittleEndian.Uint32(input[pos:])
		var best match.Candidate
		for _, v := range r.reps {
			d := int(v)
			if d != 0 && d <= maxDist && binary.LittleEndian.Uint32(input[pos-d:]) == here {
				consider(&best, &r, match.Length(input, pos, d, room), d)
			}
		}
		at := pos
		step := links.Back(pos)
		for checked := 0; step != 0 && checked < p.cut; checked++ {
			at -= step
			d := pos - at
			if d > maxDist {
				break
			}
			if d != int(r.reps[0]) && binary.LittleEndian.Uint32(input[at:]) == here {
				consider(&best, &r, match.Length(input, pos, d, room), d)
			}
			step = links.Back(at)
		}
		if best.Length != 0 && best.Score > greedyLeast {
			tokens = append(tokens, matchToken(best.Length, best.Distance))
			r.remember(uint32(best.Length), uint32(best.Distance))
			pos += best.Length
			misses = 0
			continue
		}
		if misses < greedyShortMisses && withShorts {
			if n, d := c.shortMatch(input, pos, end, &r, maxDist, false); n != 0 {
				tokens = append(tokens, matchToken(n, d))
				r.remember(uint32(n), uint32(d))
				pos += n
				misses++
				continue
			}
		}
		misses++
		skipped := 1 + min(misses>>greedyMissShift, end-pos-1)
		for _, b := range input[pos : pos+skipped] {
			tokens = append(tokens, literal(b))
		}
		pos += skipped
	}
	c.opt.tokens = tokens
	return tokens
}
