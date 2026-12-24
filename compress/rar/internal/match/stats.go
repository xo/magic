// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/byte_stats.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package match

import "math"

// Counts gives how many times each byte value is in b.
func Counts(b []byte) [256]uint32 {
	// Four tables, so that a run does not wait for its own count.
	var c [4][256]uint32
	for ; len(b) >= 4; b = b[4:] {
		c[0][b[0]]++
		c[1][b[1]]++
		c[2][b[2]]++
		c[3][b[3]]++
	}
	for _, v := range b {
		c[0][v]++
	}
	for i := range c[0] {
		c[0][i] += c[1][i] + c[2][i] + c[3][i]
	}
	return c[0]
}

// Entropy gives the entropy of counts in bits for each symbol, or 8 for no
// symbols. The sum runs in the order of the symbols, always, because the
// encoders compare it with thresholds.
func Entropy(counts *[256]uint32) float64 {
	total := uint64(0)
	for _, c := range counts {
		total += uint64(c)
	}
	if total == 0 {
		return 8
	}
	// Rust sums floats from minus zero, which only shows in the sign.
	sum := math.Copysign(0, -1)
	for _, c := range counts {
		if c != 0 {
			p := float64(c) / float64(total)
			// The conversion keeps a compiler from fusing the operations.
			sum += float64(-p * Log2(p))
		}
	}
	return sum
}
