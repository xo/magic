// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/rar50/write/plan.rs and the levels of
// filter_policy.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

// Package pack50 packs the members of RAR 5 and RAR 7 archives.
package pack50

import (
	"errors"
	"math/bits"

	"github.com/xo/magic/compress/rar/internal/gang"
)

// Search tells what filters a Packer uses.
type Search uint8

// The choices of a Search.
const (
	// Auto searches the filters that make a member smaller. Level 1 uses none.
	Auto Search = iota
	// None uses no filter.
	None
	// Named uses the filter that Options.Filter names.
	Named
)

// Options are the settings of the members of an archive.
type Options struct {
	// Level is from 0, which stores, to 5.
	Level int
	// V7 allows the dictionaries of RAR 7. A dictionary that RAR 5 can name
	// still gives members that RAR 5 can read.
	V7 bool
	// Dict is the size of the dictionary. 0 fits it to the members.
	Dict int64
	// Solid makes the members one stream.
	Solid bool
	// Search and Filter choose the filters. A solid archive has no named one.
	Search Search
	Filter Filter
	// Gang has the goroutines that the Packer can use, or is nil. The packed
	// bytes are the same with any number of them.
	Gang *gang.Gang
}

// DefaultLevel is the level of rars when none is given.
const DefaultLevel = 3

// The errors of options.
var (
	errLevel  = errors.New("rar: the level must be from 0 to 5")
	errDict   = errors.New("rar: the format does not have a dictionary of this size")
	errHost   = errors.New("rar: the dictionary is too large for this platform")
	errSolid  = errors.New("rar: a solid archive cannot have a named filter")
	errSearch = errors.New("rar: the choice of filters is unknown")
	errSize   = errors.New("rar: the size of a member is negative")
)

const (
	leastDict = 128 << 10
	// routeLimit is the most memory that coding a member whole can take. A
	// larger member is coded in runs, which can pack to other bytes. It is the
	// default of rars, which no option of rars makes larger.
	routeLimit = 256 << 20
)

// levels are the parses of the levels, without the reach.
var levels = [6]parse{
	1: {cut: 4, greedy: true, lookahead: 2, nice: 512, passes: 3},
	2: {cut: 8, lazy: true, lookahead: 2, nice: 512, passes: 3},
	3: {cut: 8, lazy: true, optimal: true, lookahead: 2, nice: 64, passes: 2, impatience: 1},
	4: {cut: 32, lazy: true, optimal: true, lookahead: 2, nice: 64, passes: 2},
	5: {cut: 128, lazy: true, optimal: true, lookahead: 2, nice: 512, passes: 4},
}

// fitDict gives the smallest dictionary that reaches past content, up to the
// largest one of the level.
//
// rars makes it smaller when a job would take more than 251 MiB. No level
// comes to that with the default limits, so this does not count the memory.
func fitDict(content int64, level int) int64 {
	most := int64(1 << 20)
	switch {
	case level >= 5:
		most = 16 << 20
	case level >= 3:
		most = 4 << 20
	}
	size := int64(leastDict)
	for size < most && size <= content {
		size *= 2
	}
	return size
}

// dictFields gives the fields of a header for a dictionary of size bytes.
func dictFields(v7 bool, size int64) (power, fraction uint64, ok bool) {
	if size < leastDict {
		return 0, 0, false
	}
	if !v7 {
		n := bits.TrailingZeros64(uint64(size))
		return uint64(n - 17), 0, size == 1<<n && n <= 32
	}
	if size%4096 != 0 {
		return 0, 0, false
	}
	units := uint64(size) / 4096
	for units > 63 {
		if units%2 != 0 || power == 31 {
			return 0, 0, false
		}
		units /= 2
		power++
	}
	return power, units - 32, true
}

// CheckDict tells whether the format has a dictionary of size bytes.
func CheckDict(v7 bool, size int64) error {
	if _, _, ok := dictFields(false, size); ok {
		return nil
	}
	if _, _, ok := dictFields(true, size); ok && v7 {
		return nil
	}
	return errDict
}

// plan is what the options come to for the members of an archive.
type plan struct {
	parse  parse
	level  int
	dict   int64
	v7     bool // The members have the algorithm of RAR 7.
	solid  bool
	search Search
	filter Filter
}

func newPlan(o Options, sizes []int64) (plan, error) {
	p := plan{level: o.Level, solid: o.Solid, search: o.Search, filter: o.Filter}
	if o.Level < 0 || o.Level > 5 {
		return p, errLevel
	}
	switch o.Search {
	case Auto, None:
	case Named:
		if o.Solid {
			return p, errSolid
		}
		if err := o.Filter.check(); err != nil {
			return p, err
		}
	default:
		return p, errSearch
	}
	if o.Level == 1 && o.Search == Auto {
		p.search = None
	}
	content := int64(0)
	for _, n := range sizes {
		if n < 0 {
			return p, errSize
		}
		if o.Solid {
			content += min(n, 1<<62-content)
		} else {
			content = max(content, n)
		}
	}
	if o.Level == 0 {
		content = 0
	}
	p.dict = o.Dict
	if p.dict == 0 {
		p.dict = fitDict(content, o.Level)
	}
	if err := CheckDict(o.V7, p.dict); err != nil {
		return p, err
	}
	_, _, old := dictFields(false, p.dict)
	p.v7 = !old
	if p.dict > int64(^uint(0)>>1)/4 {
		return p, errHost
	}
	p.parse = levels[o.Level]
	p.parse.reach = int(p.dict)
	return p, nil
}

// info gives the compression field of a header.
func (p *plan) info(store, continues bool) uint64 {
	power, fraction, _ := dictFields(p.v7, p.dict)
	info := power<<10 | fraction<<15
	if p.v7 {
		info |= 1
	}
	if !store {
		info |= uint64(p.level) << 7
	}
	if continues {
		info |= 0x40
	}
	return info
}

// routeSize gives a guess of the memory that coding a member of size bytes
// whole takes.
func (p *plan) routeSize(size int64) int64 {
	if size >= routeLimit {
		return size
	}
	window := max(min(p.dict, size), blockSize)
	window = 1 << bits.Len64(uint64(window-1))
	block := min(size, maxBlock)
	const more = 3 << 20
	if p.parse.optimal {
		return size*4 + window*17 + block*160 + more
	}
	return size*4 + window*13 + block*64 + more
}

// codesWhole tells whether a member is coded whole. Otherwise it is coded in
// runs, each with its own filters.
func (p *plan) codesWhole(size int64) bool {
	switch {
	case p.solid || p.search == None:
		return false
	case p.routeSize(size) <= routeLimit:
		// The runs of a lazy parse pack as the whole member does, but for
		// the filters of a member that is mostly text.
		return p.search != Auto || p.parse.optimal || size <= searchPiece
	}
	return false
}

// runSize is the least size of a run that is not the last one.
func (p *plan) runSize() int {
	n := max(p.parse.reach, maxBlock)
	if p.parse.optimal && !p.solid {
		// The dictionary can be longer than the runs of a member.
		n = min(n, searchPiece)
	}
	return n
}

// takesTail tells whether a run takes the rest of its member, unread bytes. It
// does if the rest would be too short to search a tree.
func (p *plan) takesTail(unread int64) bool {
	n := p.runSize()
	if n >= p.parse.reach {
		return false
	}
	run := int(min(unread, int64(n)))
	return !searchesTree(p.parse.reach+run, p.parse.reach, &p.parse)
}
