// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/match_finder.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package match

import (
	"encoding/binary"
	"math/bits"
)

// TreeMaxRuns is the most runs that a search of a Tree gives. They are the
// longest ones.
const TreeMaxRuns = 8

// The hash of a Tree covers treeMin bytes, and has treeBits bits.
const (
	treeMin  = 4
	treeBits = 17
)

// A search that loses its patience counts a node that does not lengthen a
// match of fewer than impatientShort bytes as impatientNode nodes.
const (
	impatientShort = 6
	impatientNode  = 4
)

// Run is a match of a length and a distance.
type Run struct {
	Length   uint32
	Distance uint32
}

// Cut tells how far a search of a Tree goes.
type Cut struct {
	// Nodes is the most nodes that a search visits.
	Nodes int
	// Impatience makes a search end sooner where its matches stay short. It
	// is 0, 1 or 2.
	Impatience uint8
}

// Tree is a finder that keeps the positions with the same hash in a binary
// tree, in the order of the bytes that follow them. One descent finds every
// match of a position and inserts it.
type Tree struct {
	head []uint32
	// son holds two links for each slot of the window: the child whose bytes
	// are lower, then the other. A link is the distance back from the node to
	// its child, and 0 for none.
	son  []uint32
	mask int
	// origin is what rebasing added to the positions.
	origin  int
	journal *Journal
}

// NewTree makes a tree that keeps the last window positions.
func NewTree(window int) *Tree {
	window = ceilPower(window)
	t := &Tree{
		head: make([]uint32, 1<<treeBits),
		son:  make([]uint32, 2*window),
		mask: window - 1,
	}
	fill(t.head, noLink)
	return t
}

// TreeSlotBytes gives the bytes that rars uses for the links of one position
// in a tree of a window. Some encoders choose the size of a run by it.
func TreeSlotBytes(window int) int {
	if ceilPower(window) <= 1<<24 {
		return 6
	}
	return 8
}

// TreeBytes gives the bytes that a tree of a window allocates in rars.
func TreeBytes(window int) int64 {
	return 4<<treeBits + int64(TreeSlotBytes(window))*int64(ceilPower(window))
}

// Window gives the number of positions that the tree keeps.
func (t *Tree) Window() int {
	return t.mask + 1
}

// Reset drops every position, and keeps the memory.
func (t *Tree) Reset() {
	fill(t.head, noLink)
	t.origin = 0
	t.journal = nil
}

// Insert puts the positions from start to end in the tree, with the descent
// that Matches makes for the limit that lenLimit gives. It leaves out noise,
// in cells that count from end.
func (t *Tree) Insert(input []byte, start, end int, lenLimit func(pos int) int, cut Cut) {
	noise := NewNoiseCells(end)
	for pos := start; pos < end && pos+treeMin <= len(input); pos++ {
		if !noise.Skips(input, pos) {
			t.descend(input, pos, lenLimit(pos), 0, cut, nil, false)
		}
	}
}

// Matches inserts pos and appends its matches to out. Their lengths and their
// distances both rise, so each is the nearest one of its length. None is
// farther than maxDistance. lenLimit is at least 4 and input holds that many
// bytes at pos. A match of lenLimit bytes can be longer. The positions must
// come in order.
func (t *Tree) Matches(input []byte, pos, lenLimit, maxDistance int, cut Cut, out []Run) []Run {
	return t.descend(input, pos, lenLimit, maxDistance, cut, out, true)
}

func (t *Tree) descend(input []byte, pos, lenLimit, maxDistance int, cut Cut, out []Run, want bool) []Run {
	first := len(out)
	h := Mix(binary.LittleEndian.Uint32(input[pos:]), treeBits)
	link := t.head[h]
	current := resolve(pos, link)
	son, mask := t.son, t.mask
	lowest := max(pos-mask, 0)
	// ptr1 waits for the next lower node, and ptr0 for the next other one.
	// owner1 and owner0 are the nodes that these links belong to.
	ptr1 := ((pos + t.origin) & mask) << 1
	ptr0 := ptr1 + 1
	owner0, owner1 := pos, pos
	floor := pos
	budget := cut.Nodes
	longest := treeMin - 1
	len0, len1 := 0, 0
	j := t.journal
	if j != nil {
		j.writes = append(j.writes, write{at: uint32(h) | journalHead, was: link})
	}
	t.head[h] = uint32(pos)
	cur := input[pos : pos+lenLimit]
	for {
		if current >= floor || current < lowest || budget == 0 {
			if j != nil {
				j.note(son, ptr0)
				j.note(son, ptr1)
			}
			son[ptr0], son[ptr1] = 0, 0
			return out
		}
		budget--
		pair := ((current + t.origin) & mask) << 1
		n := min(len0, len1)
		old := input[current : current+lenLimit]
		old = old[:len(cur)]
		for {
			if len(cur)-n >= 8 {
				x := binary.LittleEndian.Uint64(cur[n:]) ^ binary.LittleEndian.Uint64(old[n:])
				if x == 0 {
					n += 8
					continue
				}
				n += bits.TrailingZeros64(x) >> 3
				break
			}
			for n < len(cur) && cur[n] == old[n] {
				n++
			}
			break
		}
		if n > longest {
			if d := pos - current; want && d <= maxDistance {
				run := Run{Length: uint32(n), Distance: uint32(d)}
				if len(out)-first == TreeMaxRuns {
					// The shortest run makes way.
					copy(out[first:], out[first+1:])
					out[len(out)-1] = run
				} else {
					out = append(out, run)
				}
			}
			longest = n
			if n == lenLimit {
				// The node and the new position have the same bytes, so the
				// new one takes the children, and the node drops out.
				if j != nil {
					j.note(son, ptr1)
					j.note(son, ptr0)
				}
				son[ptr1] = t.adopt(owner1, current, son[pair])
				son[ptr0] = t.adopt(owner0, current, son[pair+1])
				return out
			}
		} else if cut.Impatience > 0 {
			if longest < impatientShort {
				budget = max(budget-(impatientNode-1), 0)
			}
			if cut.Impatience > 1 && n < treeMin {
				budget = 0
			}
		}
		// Every node below this one compares as it does up to n bytes.
		floor = current
		if old[n] < cur[n] {
			if j != nil {
				j.note(son, ptr1)
			}
			son[ptr1] = uint32(owner1 - current)
			ptr1 = pair + 1
			owner1 = current
			len1 = n
			current -= int(son[ptr1])
		} else {
			if j != nil {
				j.note(son, ptr0)
			}
			son[ptr0] = uint32(owner0 - current)
			ptr0 = pair
			owner0 = current
			len0 = n
			current -= int(son[ptr0])
		}
	}
}

// adopt gives the link from owner to the child that node holds at link. A
// child that is out of the window, or before the first position, is none.
func (t *Tree) adopt(owner, node int, link uint32) uint32 {
	if link == 0 || int(link) > node {
		return 0
	}
	d := owner - (node - int(link))
	if d > t.mask {
		return 0
	}
	return uint32(d)
}

// Rebase counts the positions of the tree from base, as a window that starts
// there does. The positions before base drop out. newest is the newest
// position that the tree holds, as it counted them.
func (t *Tree) Rebase(base, newest int) {
	if base == 0 {
		return
	}
	for i, link := range t.head {
		if at := resolve(newest, link); at == NoPosition || at < base {
			t.head[i] = noLink
		} else {
			t.head[i] = uint32(at - base)
		}
	}
	t.origin += base
}

// journalHead marks the write of a head in a journal.
const journalHead = 1 << 31

// Journal holds the links that descents wrote over, so that a tree can take
// the descents back.
type Journal struct {
	writes []write
}

// write is the index of a link and what it held.
type write struct {
	at  uint32
	was uint32
}

func (j *Journal) note(son []uint32, at int) {
	j.writes = append(j.writes, write{at: uint32(at), was: son[at]})
}

// Journals tells whether a journal can name every link of the tree.
func (t *Tree) Journals() bool {
	return t.mask < 1<<30
}

// StartJournal makes the tree note each link that it writes from now on.
func (t *Tree) StartJournal() {
	t.journal = &Journal{}
}

// TakeBack undoes every descent since StartJournal, and ends the journal.
func (t *Tree) TakeBack() {
	if t.journal == nil {
		return
	}
	w := t.journal.writes
	for i := len(w) - 1; i >= 0; i-- {
		if w[i].at&journalHead != 0 {
			t.head[w[i].at&^journalHead] = w[i].was
		} else {
			t.son[w[i].at] = w[i].was
		}
	}
	t.journal = nil
}

// Committed is a match that a search of a block was sure of, so that it did
// not search the positions inside it. A parse that steps into it another way
// uses what is left of it there.
type Committed struct {
	Start int
	// End is the first position past the part that was not searched.
	End      int
	Length   uint32
	Distance uint32
}

// Tail gives what is left of the match at pos, and whether that is a match.
func (c *Committed) Tail(pos int) (Run, bool) {
	left := int(c.Length) - (pos - c.Start)
	if pos < c.Start || pos >= c.End || left < 4 {
		return Run{}, false
	}
	return Run{Length: uint32(left), Distance: c.Distance}, true
}
