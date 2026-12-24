// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/x86_filter_scan.rs and the table scanner of
// src/filter_search.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"slices"
)

// The gaps in bytes that end a cluster of opcodes, and those that end a span
// of clusters.
const (
	clusterGap = 4096
	tightGap   = 512
	spanGap    = 32768
)

const (
	codePadding    = 16
	maxClusters    = 8
	maxSpans       = 4
	leastInSpan    = 4
	leastInCluster = 2
)

// extent is a range of bytes.
type extent struct {
	start, end int
}

func (e extent) len() int {
	return e.end - e.start
}

// codeRegions gives where data has clusters of the opcodes of x86 calls and
// jumps, in order and apart from each other.
func codeRegions(data []byte) []extent {
	all := clusterRanges(data, clusterGap)
	for _, e := range clusterRanges(data, tightGap) {
		all = appendNew(all, e)
	}
	slices.SortFunc(all, func(a, b extent) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.end, b.end))
	})
	merged := all[:0]
	for _, e := range all {
		if n := len(merged); n > 0 && e.start <= merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, e.end)
			continue
		}
		merged = append(merged, e)
	}
	return merged
}

func appendNew(all []extent, e extent) []extent {
	if slices.Contains(all, e) {
		return all
	}
	return append(all, e)
}

// cluster is a group of opcodes: the first one, the last one and the number.
type cluster struct {
	start, last, count int
}

func (c cluster) padded(n int) extent {
	return extent{max(c.start-codePadding, 0), min(c.last+5+codePadding, n)}
}

func clusterRanges(data []byte, gap int) []extent {
	if len(data) <= 5 {
		return nil
	}
	var clusters []cluster
	open := cluster{}
	keep := func() {
		if open.count >= leastInCluster {
			clusters = append(clusters, open)
		}
	}
	for at := nextOpcode(data, 0); at >= 0; at = nextOpcode(data, at+1) {
		if open.count > 0 && at-open.last <= gap {
			open.last = at
			open.count++
			continue
		}
		keep()
		open = cluster{at, at, 1}
	}
	keep()

	var ranges []extent
	spans := 0
	span := cluster{}
	keepSpan := func() {
		if span.count >= leastInSpan && spans < maxSpans {
			ranges = appendNew(ranges, span.padded(len(data)))
			spans++
		}
	}
	for _, c := range clusters {
		if span.count > 0 && c.start-span.last <= spanGap {
			span.last = c.last
			span.count += c.count
			continue
		}
		keepSpan()
		span = c
	}
	keepSpan()

	slices.SortFunc(clusters, func(a, b cluster) int {
		return cmp.Or(cmp.Compare(b.count, a.count), cmp.Compare(a.last-a.start, b.last-b.start),
			cmp.Compare(a.start, b.start))
	})
	for _, c := range clusters[:min(len(clusters), maxClusters)] {
		ranges = appendNew(ranges, c.padded(len(data)))
	}
	return ranges
}

const (
	// scanWindow is the size of the windows that are judged. A table loses at
	// most one window at each end.
	scanWindow = 256
	// maxStride is the size of the longest records that are looked for.
	maxStride = 32
	// strideHits is the least part of a window, in percent, that is close to
	// the byte one record back.
	strideHits = 40
	// strideTie is how close, in percent of the best one, a shorter stride
	// must come to win. A table repeats at each multiple of its stride.
	strideTie = 95
	// leastWindows is the size of the smallest table.
	leastWindows = 2
)

// table is a region of records of stride bytes.
type table struct {
	extent
	stride int
}

// tableRegions gives where data holds records of a fixed size.
func tableRegions(data []byte) []table {
	var all []table
	for at := 0; at+scanWindow <= len(data); at += scanWindow {
		stride := strideOf(data[at : at+scanWindow])
		if stride == 0 {
			continue
		}
		if n := len(all); n > 0 && all[n-1].stride == stride && all[n-1].end == at {
			all[n-1].end = at + scanWindow
			continue
		}
		all = append(all, table{extent{at, at + scanWindow}, stride})
	}
	// The end of the data is less than a window. A table that goes up to there
	// takes it if it has the same stride.
	if n := len(all); n > 0 {
		last := &all[n-1]
		if last.end == len(data)-len(data)%scanWindow && last.end < len(data) {
			if tail := data[last.end:]; len(tail) > maxStride && strideOf(tail) == last.stride {
				last.end = len(data)
			}
		}
	}
	return slices.DeleteFunc(all, func(t table) bool {
		return t.len() < leastWindows*scanWindow || mostlyZeros(data[t.start:t.end], t.stride)
	})
}

// mostlyZeros tells whether delta changes too few bytes of region.
func mostlyZeros(region []byte, stride int) bool {
	if len(region) < stride {
		return false
	}
	behind := region[:len(region)-stride]
	zeros := 0
	for _, b := range behind {
		if b == 0 {
			zeros++
		}
	}
	return zeros*16 >= len(behind)*15
}

// strideOf gives the size of the records of a window, or 0.
func strideOf(window []byte) int {
	var hits [maxStride + 1]int
	best := 0
	for stride := 1; stride <= maxStride; stride++ {
		hits[stride] = near(window[maxStride:], window[maxStride-stride:])
		best = max(best, hits[stride])
	}
	if best*100 < (len(window)-maxStride)*strideHits {
		return 0
	}
	stride := 1
	for hits[stride]*100 < best*strideTie {
		stride++
	}
	return stride
}

// near gives how many bytes of a are within 2 of those of b, which is longer.
func near(a, b []byte) int {
	const (
		high = 0x8080_8080_8080_8080
		ones = 0x0101_0101_0101_0101
	)
	n, i := 0, 0
	b = b[:len(a)]
	for ; len(a)-i >= 8; i += 8 {
		x, y := binary.LittleEndian.Uint64(a[i:]), binary.LittleEndian.Uint64(b[i:])
		// Each byte is x-y+2, which is at most 4 for a byte that counts.
		d := (x | high - y&^high) ^ (x^^y)&high
		d = (d&^high + 2*ones) ^ d&high
		n += bits.OnesCount64(^((d&^high + (0x7f-4)*ones) | d) & high)
	}
	for ; i < len(a); i++ {
		if a[i]-b[i]+2 <= 4 {
			n++
		}
	}
	return n
}
