// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/ppmd/pool.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74), and changes it: the pool is a
// table of pieces, and not one mapping of the declared size.

package ppmd

import "encoding/binary"

// The pool grows in pages as the model uses it, so that a damaged block that
// declares 256 MiB costs only the pages that it reaches (D74). A page is a
// multiple of 12 bytes, and restart puts the units on multiples of 12, so no
// field lies across two pages. A page is reached through chunks of a power of
// two, and a chunk goes on for some bytes into the next one of its page.
const (
	chunkBits  = 18
	chunkSize  = 1 << chunkBits
	chunkMask  = chunkSize - 1
	chunkSlack = 16
	pageChunks = 3
	pageSize   = pageChunks * chunkSize
	numChunks  = 2048 // More than 256 MiB, and a power of two.
)

type chunk = [chunkSize + chunkSlack]byte

// pool is the memory of a model, as offsets from 0.
type pool struct {
	chunks [numChunks]*chunk

	// The text exists up to textEnd, the units that grow upwards up to loEnd,
	// and the contexts that grow downwards from hiStart.
	textEnd, loEnd, hiStart uint32

	// run holds the states that lie across two chunks, for states.
	run [256 * stateSize]byte
}

// needAt makes the page of an offset, and gives the start of the page.
func (p *pool) needAt(at uint32) uint32 {
	page := at / pageSize
	if first := page * pageChunks; p.chunks[first%numChunks] == nil {
		p.setPage(first, make([]byte, pageSize+chunkSlack))
	}
	return page * pageSize
}

func (p *pool) setPage(first uint32, page []byte) {
	for i := range uint32(pageChunks) {
		p.chunks[(first+i)%numChunks] = (*chunk)(page[i*chunkSize:])
	}
}

// needRange makes the pages of the offsets from start to end, and gives the
// end of the last page.
func (p *pool) needRange(start, end uint32) uint32 {
	at := p.needAt(start)
	for at+pageSize < end {
		at = p.needAt(at + pageSize)
	}
	return at + pageSize
}

// clone takes copies of the pages of q.
func (p *pool) clone(q *pool) {
	for first := uint32(0); first+pageChunks <= numChunks; first += pageChunks {
		if q.chunks[first] == nil {
			continue
		}
		page := make([]byte, pageSize+chunkSlack)
		for i := range uint32(pageChunks) {
			copy(page[i*chunkSize:], q.chunks[first+i][:])
		}
		p.setPage(first, page)
	}
}

func (p *pool) u8(at uint32) byte {
	return p.chunks[at>>chunkBits%numChunks][at&chunkMask]
}

func (p *pool) setU8(at uint32, v byte) {
	p.chunks[at>>chunkBits%numChunks][at&chunkMask] = v
}

func (p *pool) u16(at uint32) uint32 {
	return uint32(binary.LittleEndian.Uint16(p.chunks[at>>chunkBits%numChunks][at&chunkMask:]))
}

func (p *pool) setU16(at, v uint32) {
	binary.LittleEndian.PutUint16(p.chunks[at>>chunkBits%numChunks][at&chunkMask:], uint16(v))
}

func (p *pool) u32(at uint32) uint32 {
	return binary.LittleEndian.Uint32(p.chunks[at>>chunkBits%numChunks][at&chunkMask:])
}

func (p *pool) setU32(at, v uint32) {
	binary.LittleEndian.PutUint32(p.chunks[at>>chunkBits%numChunks][at&chunkMask:], v)
}

// states gives the bytes of n states, to read only. They hold until the next
// call of states or the next change of the states.
func (p *pool) states(at, n uint32) []byte {
	size := n * stateSize
	// The slack does not count, because that of the last chunk is not used.
	if off := at & chunkMask; off+size <= chunkSize {
		return p.chunks[at>>chunkBits%numChunks][off : off+size]
	}
	run := p.run[:size]
	for i := uint32(0); i < size; i += stateSize {
		binary.LittleEndian.PutUint16(run[i:], uint16(p.u16(at+i)))
		binary.LittleEndian.PutUint32(run[i+2:], p.u32(at+i+2))
	}
	return run
}

// copyUnits copies n units between blocks that do not overlap.
func (p *pool) copyUnits(to, from, n uint32) {
	for range n {
		p.setU32(to, p.u32(from))
		p.setU32(to+4, p.u32(from+4))
		p.setU32(to+8, p.u32(from+8))
		to += unitSize
		from += unitSize
	}
}
