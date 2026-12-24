// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/bit_writer.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package match

import "encoding/binary"

// BitWriter writes the most significant bit first. The zero value is an empty
// writer.
type BitWriter struct {
	bytes []byte
	// word holds the bits that are not in bytes, in its low pending bits.
	word    uint64
	pending uint
}

// NewBitWriter makes a writer that appends to dst.
func NewBitWriter(dst []byte) *BitWriter {
	return &BitWriter{bytes: dst}
}

// ResumeBitWriter makes a writer that goes on after the first n bits of b. The
// last byte of b can hold fewer than 8 of them.
func ResumeBitWriter(b []byte, n int) *BitWriter {
	w := &BitWriter{bytes: b}
	if rest := uint(n % 8); rest != 0 {
		w.word = uint64(b[len(b)-1] >> (8 - rest))
		w.pending = rest
		w.bytes = b[:len(b)-1]
	}
	return w
}

// Reset drops every bit, and keeps the memory.
func (w *BitWriter) Reset() {
	w.bytes, w.word, w.pending = w.bytes[:0], 0, 0
}

// BitLen gives the number of bits so far.
func (w *BitWriter) BitLen() int {
	return len(w.bytes)*8 + int(w.pending)
}

// ByteLen gives the number of bytes that the bits so far take.
func (w *BitWriter) ByteLen() int {
	return (w.BitLen() + 7) / 8
}

// Write writes the low n bits of v. n is at most 56.
func (w *BitWriter) Write(v uint64, n uint) {
	if w.pending+n > 64 {
		w.flush()
	}
	w.word = w.word<<n | v&(1<<n-1)
	w.pending += n
}

// WriteCode writes the code of a symbol.
func (w *BitWriter) WriteCode(c Code) {
	w.Write(uint64(c.Bits), uint(c.Len))
}

// WriteBit writes one bit.
func (w *BitWriter) WriteBit(bit bool) {
	if bit {
		w.Write(1, 1)
	} else {
		w.Write(0, 1)
	}
}

// flush moves the whole bytes of word to bytes.
func (w *BitWriter) flush() {
	if w.pending < 8 {
		return
	}
	whole := w.pending / 8
	// The shift puts the oldest bit at the top.
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], w.word<<(64-w.pending))
	w.bytes = append(w.bytes, b[:whole]...)
	w.pending %= 8
	w.word &= 1<<w.pending - 1
}

// Finish gives the bytes, with zero bits after the last one. The writer must
// not be used after that, except for a Reset, which takes the bytes back.
func (w *BitWriter) Finish() []byte {
	w.flush()
	if w.pending != 0 {
		w.bytes = append(w.bytes, byte(w.word<<(8-w.pending)))
		w.word, w.pending = 0, 0
	}
	return w.bytes
}

// TakeBytes gives the bytes that no later bit can change, and keeps a last one
// that is not full. The next bits go to new memory.
func (w *BitWriter) TakeBytes() []byte {
	w.flush()
	b := w.bytes
	w.bytes = nil
	return b
}

// Append writes the bits of o, which do not have to start at a byte here.
func (w *BitWriter) Append(o *BitWriter) {
	w.flush()
	b := o.bytes
	if w.pending == 0 {
		w.bytes = append(w.bytes, b...)
	} else {
		for ; len(b) >= 4; b = b[4:] {
			w.Write(uint64(binary.BigEndian.Uint32(b)), 32)
		}
		for _, v := range b {
			w.Write(uint64(v), 8)
		}
	}
	if o.pending > 32 {
		w.Write(o.word>>32, o.pending-32)
	}
	w.Write(o.word, min(o.pending, 32))
}
