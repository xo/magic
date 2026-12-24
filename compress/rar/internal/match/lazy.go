// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/lazy_parse.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package match

// Candidate is a match that a parse can take, with a score of what it saves.
type Candidate struct {
	Length   int
	Distance int
	Score    int
}

// Better tells whether c is a better choice than d. A higher score is better,
// then a greater length, then a lower distance.
func (c Candidate) Better(d Candidate) bool {
	if c.Score != d.Score {
		return c.Score > d.Score
	}
	if c.Length != d.Length {
		return c.Length > d.Length
	}
	return c.Distance < d.Distance
}

// Offer puts c in best if best is empty or c is better. A Candidate of length
// 0 is empty.
func (c Candidate) Offer(best *Candidate) {
	if best.Length == 0 || c.Better(*best) {
		*best = c
	}
}

// SkippedLiteralScore is what each literal before a match costs it.
const SkippedLiteralScore = 8

// Defer tells whether a literal is better than current, because bestAt finds a
// better match within lookahead positions. bestAt gives a Candidate of length
// 0 where there is none. If the answer is yes, next is the match at pos+1, so
// that the caller does not search there again.
func Defer(pos, end, lookahead int, current Candidate, bestAt func(pos int) Candidate) (next Candidate, literal bool) {
	for skipped := 1; skipped <= max(lookahead, 1) && pos+skipped < end; skipped++ {
		c := bestAt(pos + skipped)
		if skipped == 1 {
			next = c
		}
		if c.Length != 0 && c.Score > current.Score+skipped*SkippedLiteralScore {
			return next, true
		}
	}
	return Candidate{}, false
}

// Found is a length below 512 and a distance below 8 MiB in four bytes.
type Found uint32

// NewFound packs a length and a distance.
func NewFound(length, distance int) Found {
	return Found(distance<<9 | length)
}

// Length gives the length.
func (f Found) Length() int {
	return int(f & 511)
}

// Distance gives the distance.
func (f Found) Distance() int {
	return int(f >> 9)
}
