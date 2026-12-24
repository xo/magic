// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/lz_copy.rs and src/codec/lz_slots.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes them: a history grows as the output does.

package unpack

import "encoding/binary"

// The slots of lengths and distances that RAR 2.0 and 2.9 share. RAR 2.0 uses
// the first 48 slots of the distances.
const lengthSize = 28

var (
	lengthBase = [lengthSize]uint8{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28,
		32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224,
	}
	lengthBits = [lengthSize]uint8{
		0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
	}
	shortBase          = [8]uint8{0, 4, 8, 16, 32, 64, 128, 192}
	shortBits          = [8]uint8{2, 2, 3, 4, 5, 6, 6, 6}
	distBase, distBits = distSlots()
)

func distSlots() (base [distSize29]uint32, bits [distSize29]uint8) {
	next := uint32(0)
	for i := range base {
		switch {
		case i < 4:
		case i < 34:
			bits[i] = uint8(i/2 - 1)
		case i < 48:
			bits[i] = 16
		default:
			bits[i] = 18
		}
		base[i] = next
		next += 1 << bits[i]
	}
	return base, bits
}

// unsetDist is a distance that no match has set. It is past every threshold,
// and before the start of every stream, as in unrar.
const unsetDist = 1<<32 - 1

// slack is the room after the bytes of a history that copy can write to.
const slack = 32

// history holds the newest bytes of a stream, the ones that a match can reach
// and the ones that were not handed on. RAR 2.0 and 2.9 share it.
type history struct {
	buf  []byte // Its bytes from n on have no meaning.
	n    int
	base int64 // The position in the stream of the first byte of buf.

	// The rest of a match that stopped at the end of a chunk.
	restLen  int
	restDist uint32
	restZero bool
}

// reset forgets every byte.
func (h *history) reset() {
	h.n, h.base, h.restLen = 0, 0, 0
}

// pos gives the position in the stream after the newest byte.
func (h *history) pos() int64 {
	return h.base + int64(h.n)
}

// room makes room for n more bytes. most is the size that a history rarely
// passes.
func (h *history) room(n, most int) {
	need := h.n + n + slack
	if need <= len(h.buf) {
		return
	}
	buf := make([]byte, max(need, min(2*len(h.buf), most+slack)))
	copy(buf, h.buf[:h.n])
	h.buf = buf
}

// raw gives the bytes between two positions, which must be held.
func (h *history) raw(start, end int64) []byte {
	return h.buf[int(start-h.base):int(end-h.base)]
}

// drop forgets the bytes before the position at.
func (h *history) drop(at int64) {
	h.n = copy(h.buf, h.buf[int(at-h.base):h.n])
	h.base = at
}

// put adds one byte. room was called before it.
func (h *history) put(c byte) {
	h.buf[h.n] = c
	h.n++
}

// copy adds n bytes that are dist bytes back, or zeros if the match starts
// before the stream. room was called before it, and dist is not 0.
func (h *history) copy(dist uint32, n int, zero bool) {
	at := h.n
	h.n += n
	if zero {
		clear(h.buf[at:h.n])
		return
	}
	copyMatch(h.buf, at, int(dist), n)
}

// copyMatch copies n bytes to the index at from dist bytes before it. slack
// bytes of buf that follow can change.
func copyMatch(buf []byte, at, dist, n int) {
	src := at - dist
	if dist >= 8 && n <= 32 {
		for i := 0; i < n; i += 8 {
			binary.LittleEndian.PutUint64(buf[at+i:], binary.LittleEndian.Uint64(buf[src+i:]))
		}
		return
	}
	if dist == 1 {
		run, c := buf[at:at+n], buf[src]
		for i := range run {
			run[i] = c
		}
		return
	}
	if n < 16 && dist < n {
		for i := range n {
			buf[at+i] = buf[src+i]
		}
		return
	}
	// A match can read bytes that it writes. Each copy then doubles the run.
	run := buf[src : at+n]
	for k := dist; k < len(run); k *= 2 {
		copy(run[k:], run[:k])
	}
}
