// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/x86_filter_scan.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: it uses slices.

package pack

import (
	"cmp"
	"slices"
)

// span is the bytes from start to end.
type span struct {
	start, end int
}

func (s span) len() int { return s.end - s.start }

const (
	x86ClusterGap      = 4096
	x86TightClusterGap = 512
	x86SpanClusterGap  = 32768
	x86RangePadding    = 16
	x86MaxRanges       = 8
	x86MaxSpanRanges   = 4
	x86MinSpanOpcodes  = 4
)

// cluster is a run of opcodes that are near each other.
type cluster struct {
	first, last, opcodes int
}

// nextX86 gives the position of the next call or jump from pos on, or -1.
func nextX86(data []byte, pos, end int) int {
	for ; pos < end; pos++ {
		if data[pos]&0xfe == 0xe8 {
			return pos
		}
	}
	return -1
}

// x86Ranges gives the ranges that look like x86 code. They can overlap.
func x86Ranges(data []byte) []span {
	ranges := x86RangesWithGap(data, x86ClusterGap)
	for _, r := range x86RangesWithGap(data, x86TightClusterGap) {
		if !slices.Contains(ranges, r) {
			ranges = append(ranges, r)
		}
	}
	return ranges
}

func x86RangesWithGap(data []byte, gap int) []span {
	if len(data) <= 5 {
		return nil
	}
	var clusters []cluster
	var c cluster
	end := len(data) - 4
	for pos := nextX86(data, 0, end); pos >= 0; pos = nextX86(data, pos+1, end) {
		if c.opcodes != 0 && pos-c.last <= gap {
			c.last = pos
			c.opcodes++
			continue
		}
		if c.opcodes >= 2 {
			clusters = append(clusters, c)
		}
		c = cluster{pos, pos, 1}
	}
	if c.opcodes >= 2 {
		clusters = append(clusters, c)
	}

	var ranges []span
	push := func(first, last int) {
		r := span{max(first-x86RangePadding, 0), min(last+5+x86RangePadding, len(data))}
		if !slices.Contains(ranges, r) {
			ranges = append(ranges, r)
		}
	}
	spans := 0
	pushSpan := func(s cluster) {
		if s.opcodes >= x86MinSpanOpcodes && spans < x86MaxSpanRanges {
			push(s.first, s.last)
			spans++
		}
	}
	var s cluster
	for _, c := range clusters {
		if s.opcodes != 0 && c.first-s.last <= x86SpanClusterGap {
			s.last = c.last
			s.opcodes += c.opcodes
			continue
		}
		pushSpan(s)
		s = c
	}
	pushSpan(s)

	slices.SortFunc(clusters, func(a, b cluster) int {
		return cmp.Or(
			cmp.Compare(b.opcodes, a.opcodes),
			cmp.Compare(a.last-a.first, b.last-b.first),
			cmp.Compare(a.first, b.first),
		)
	})
	for _, c := range clusters[:min(len(clusters), x86MaxRanges)] {
		push(c.first, c.last)
	}
	return ranges
}

// disjoint joins the ranges that touch.
func disjoint(ranges []span) []span {
	slices.SortFunc(ranges, func(a, b span) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.end, b.end))
	})
	out := ranges[:0]
	for _, r := range ranges {
		if n := len(out); n != 0 && r.start <= out[n-1].end {
			out[n-1].end = max(out[n-1].end, r.end)
			continue
		}
		out = append(out, r)
	}
	return out
}
