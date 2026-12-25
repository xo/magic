// Package quantum decodes Quantum, a compression that CAB archives can use.
// Quantum is an LZ77 encoding with an arithmetic coder, whose models change
// after each symbol. A frame of a CAB archive holds up to 32768 bytes of
// output. The arithmetic coder starts again with each frame, and the models
// and the window go on, so the decoder reads the frames of a folder in their
// order.
//
// A stream has seven selectors. Selectors 0 to 3 give a literal, each one
// from its own quarter of the 256 bytes. Selectors 4 and 5 give a match of 3
// and 4 bytes. Selector 6 gives a match of 5 to 259 bytes.
//
// Quantum is not a format of libmagic, so the package does not register with
// github.com/xo/magic/compress (D61). The code is written from the page
// "Quantum compression format", http://www.russotto.net/quantumcomp.html,
// which gives the tables, the models and the steps of the decoder. No code of
// another decoder was read. 7z and cabextract extract the same files as the
// decoder from the cabinets of its tests.
package quantum

import (
	"errors"
	"fmt"
	"math/bits"
)

// FrameSize is the most bytes that a frame decodes to. Every frame of a
// folder of a CAB archive but the last decodes to this many.
const FrameSize = 32768

// ErrCorrupt reports data that Quantum does not allow. The errors of a
// decoder wrap it with the fault.
var ErrCorrupt = errors.New("quantum: corrupt data")

// The smallest and the largest window, as powers of two.
const (
	minWindow = 10
	maxWindow = 21
)

// Decoder decodes the frames of one stream of Quantum, such as a folder of a
// CAB archive. It is not safe for concurrent use.
type Decoder struct {
	// win is the window, whose size is a power of two. pos is the number of
	// bytes that went into it since the last reset.
	win []byte
	pos int64

	models models
	coder  coder

	// used and over are the bytes of src that the last frame read, and the
	// bytes that its last match wrote past its end, for Used and Overrun.
	used, over int
	onMatch    func(pos int64, length, offset int) bool
	err        error
}

// NewDecoder returns a decoder with a window of windowSize bytes, a power of
// two from 2^10 to 2^21.
func NewDecoder(windowSize int) (*Decoder, error) {
	if bits.OnesCount(uint(windowSize)) != 1 || windowSize < 1<<minWindow || windowSize > 1<<maxWindow {
		return nil, fmt.Errorf("quantum: the window size %d is not a power of two from 2^%d to 2^%d", windowSize, minWindow, maxWindow)
	}
	d := &Decoder{win: make([]byte, windowSize)}
	d.Reset()
	return d, nil
}

// Reset starts the decoder again, as at the start of a stream. No match can
// reach the bytes before the reset.
func (d *Decoder) Reset() {
	d.pos, d.used, d.over, d.err = 0, 0, 0, nil
	d.coder = coder{}
	d.models.reset(bits.TrailingZeros(uint(len(d.win))))
}

// OnMatch sets a function that Decode calls for each match: the offset pos of
// the match in the output since the last reset, its length, and its distance
// offset from the bytes that it copies. When f returns false, Decode stops
// with an error that wraps ErrCorrupt. A program that must fail where another
// decoder fails uses it.
func (d *Decoder) OnMatch(f func(pos int64, length, offset int) bool) { d.onMatch = f }

// Used returns the number of bytes of src that the last frame read. A frame
// ends with 2 bits that no symbol needs, so src can hold 1 byte more of it.
func (d *Decoder) Used() int { return d.used }

// Ahead returns the number of bytes that a decoder that takes its input in
// words of 2 bytes has taken after the last frame, from the byte at Used. Such
// a decoder, as the one of cabextract, needs these bytes, so it fails at the
// end of the input when Decode does not.
func (d *Decoder) Ahead() int { return int(d.coder.ahead / 8) }

// Skip tells the decoder that the next frame starts n bytes after the byte at
// Used. Only Ahead depends on it.
func (d *Decoder) Skip(n int) {
	for range n {
		if d.coder.ahead < 8 {
			d.coder.ahead += 16
		}
		d.coder.ahead -= 8
	}
}

// Overrun returns the number of bytes that the last match of the last frame
// wrote past the end of the frame. They are not in the output. In a CAB
// archive, no match passes the end of a frame, so a number over 0 is an error
// when the frame is whole.
func (d *Decoder) Overrun() int { return d.over }

// Decode decodes the frame at the start of src, which holds n bytes of output,
// and appends the bytes to dst. The bytes after the frame in src do not
// matter. n is at most FrameSize. With an n below the size of the frame,
// Decode gives its first n bytes, and the stream cannot go on after it. With
// an n of 0, Decode reads nothing. An error wraps ErrCorrupt and breaks the
// stream, so every later call returns it too, until a reset.
func (d *Decoder) Decode(dst, src []byte, n int) ([]byte, error) {
	if d.err != nil {
		return dst, d.err
	}
	if n < 0 || n > FrameSize {
		return dst, fmt.Errorf("quantum: a frame of %d bytes is not from 0 to %d", n, FrameSize)
	}
	if n == 0 {
		d.used, d.over = 0, 0
		return dst, nil
	}
	start := len(dst)
	dst, d.err = d.frame(dst, src, n)
	if d.err != nil {
		return dst[:start], d.err
	}
	return dst, nil
}

func (d *Decoder) frame(dst, src []byte, n int) ([]byte, error) {
	c, m := &d.coder, &d.models
	c.start(src)
	d.over = 0
	mask := int64(len(d.win) - 1)
	for left := n; left > 0; {
		sel := c.symbol(&m.selector)
		if sel < 4 {
			b := c.symbol(&m.literal[sel])
			d.win[d.pos&mask] = b
			d.pos++
			dst = append(dst, b)
			left--
			if c.short() {
				return dst, fmt.Errorf("%w: the frame ends early", ErrCorrupt)
			}
			continue
		}
		length := int(sel) - 1
		if sel == 6 {
			slot := c.symbol(&m.length)
			length = 5 + int(lengthBase[slot]) + int(c.extra(uint(lengthExtra[slot])))
		}
		slot := c.symbol(&m.position[sel-4])
		offset := int64(positionBase[slot]) + int64(c.extra(uint(positionExtra[slot]))) + 1
		if c.short() {
			return dst, fmt.Errorf("%w: the frame ends early", ErrCorrupt)
		}
		if offset > d.pos || offset > int64(len(d.win)) {
			return dst, fmt.Errorf("%w: a match starts %d bytes back, before the start of the data", ErrCorrupt, offset)
		}
		if d.onMatch != nil && !d.onMatch(d.pos, length, int(offset)) {
			return dst, fmt.Errorf("%w: a match of %d bytes from %d bytes back is refused", ErrCorrupt, length, offset)
		}
		for i := range length {
			b := d.win[(d.pos-offset)&mask]
			d.win[d.pos&mask] = b
			d.pos++
			if i < left {
				dst = append(dst, b)
			}
		}
		left -= length
		d.over = max(0, -left)
	}
	d.used = c.p
	c.align()
	return dst, nil
}
