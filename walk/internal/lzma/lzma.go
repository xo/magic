//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Package lzma decodes raw LZMA and LZMA2 data as 7z does when the data is
// damaged: it gives every byte that comes before the fault.
//
// The decoders of compress/xz give nothing for a stream with a fault, as
// libmagic does. binwalk-ng runs 7z on 7-Zip archives and on xz streams that
// are not valid, and 7z keeps the start of such a stream in the file. This
// package has its own code, and copies the behavior of 7z only.
package lzma

import (
	"errors"
	"fmt"
	"io"
)

var (
	// ErrCorrupt is the error of data that is not valid.
	ErrCorrupt = errors.New("lzma: corrupt data")
	// ErrProps is the error of properties that are not valid.
	ErrProps = errors.New("lzma: properties that are not valid")
)

// The constants of LZMA.
const (
	numStates   = 12
	numPos      = 1 << 4
	endPosModel = 14
	fullDists   = 1 << (endPosModel >> 1)
	alignBits   = 4
	top         = 1 << 24
	half        = 1024 // the first value of each probability
	minDict     = 1 << 12

	// flushSize is the count of decoded bytes that go to the writer at once.
	flushSize = 64 << 10
)

// lengths is the decoder of a length.
type lengths struct {
	choice, choice2 uint16
	low, mid        [numPos][1 << 3]uint16
	high            [1 << 8]uint16
}

// decoder decodes LZMA. It holds the window and the state that one chunk of
// LZMA2 leaves to the next.
type decoder struct {
	w io.Writer

	lc, lp, pb uint
	dict       int64

	// buf holds the last bytes of the output, at least dict of them when
	// there are that many. It grows with the output, so the size of the
	// dictionary takes no memory.
	buf     []byte
	flushed int   // the bytes of buf that w has
	total   int64 // the bytes of the output
	valid   int64 // the bytes since the last reset of the dictionary

	src       []byte
	pos       int
	short     bool // a byte past the end of src was needed
	rng, code uint32

	part bool // decode a chunk that is cut

	left int64 // the bytes of the last match after the limit of decode

	state                            uint32
	rep                              [4]uint32
	lit                              []uint16
	isMatch, isRep0Long              [numStates][numPos]uint16
	isRep, isRepG0, isRepG1, isRepG2 [numStates]uint16
	posSlot                          [4][1 << 6]uint16
	posSpec                          [1 + fullDists - endPosModel]uint16
	align                            [1 << alignBits]uint16
	matchLen, repLen                 lengths
}

// props sets lc, lp and pb from their byte.
func (d *decoder) props(b byte) error {
	if b >= 9*5*5 {
		return fmt.Errorf("%w: %#x", ErrProps, b)
	}
	d.lc, d.lp, d.pb = uint(b)%9, uint(b)/9%5, uint(b)/45
	return nil
}

// reset sets the state and the probabilities to their first values.
func (d *decoder) reset() {
	n := 0x300 << (d.lc + d.lp)
	if cap(d.lit) < n {
		d.lit = make([]uint16, n)
	}
	d.lit = d.lit[:n]
	d.state, d.rep = 0, [4]uint32{}
	fill(d.lit)
	for i := range d.isMatch {
		fill(d.isMatch[i][:])
		fill(d.isRep0Long[i][:])
	}
	fill(d.isRep[:])
	fill(d.isRepG0[:])
	fill(d.isRepG1[:])
	fill(d.isRepG2[:])
	for i := range d.posSlot {
		fill(d.posSlot[i][:])
	}
	fill(d.posSpec[:])
	fill(d.align[:])
	for _, l := range []*lengths{&d.matchLen, &d.repLen} {
		l.choice, l.choice2 = half, half
		for i := range l.low {
			fill(l.low[i][:])
			fill(l.mid[i][:])
		}
		fill(l.high[:])
	}
}

func fill(p []uint16) {
	for i := range p {
		p[i] = half
	}
}

// start gives d the bytes of a stream, and reads the first 5. The first one
// is always 0.
func (d *decoder) start(src []byte) error {
	d.src, d.pos, d.short, d.left = src, 0, false, 0
	d.rng, d.code = 0xFFFFFFFF, 0
	if len(src) > 0 && src[0] != 0 {
		return fmt.Errorf("%w: a stream that starts with %#x", ErrCorrupt, src[0])
	}
	for range 5 {
		d.code = d.code<<8 | uint32(d.next())
	}
	return nil
}

// next returns the next byte of the stream.
func (d *decoder) next() byte {
	if d.pos < len(d.src) {
		d.pos++
		return d.src[d.pos-1]
	}
	d.short = true
	return 0
}

// flush gives the new bytes to the writer, and drops those that no match
// reaches.
func (d *decoder) flush() error {
	if d.flushed < len(d.buf) {
		if _, err := d.w.Write(d.buf[d.flushed:]); err != nil {
			return fmt.Errorf("writing the decoded data: %w", err)
		}
	}
	if drop := int64(len(d.buf)) - d.dict; drop > d.dict/2+flushSize {
		n := copy(d.buf, d.buf[drop:])
		d.buf = d.buf[:n]
	}
	d.flushed = len(d.buf)
	return nil
}

// put adds one byte to the output.
func (d *decoder) put(b byte) {
	d.buf = append(d.buf, b)
	d.total++
	d.valid++
}

// norm takes a byte into the range coder when the range is small.
func (d *decoder) norm() {
	if d.rng < top {
		d.rng <<= 8
		d.code = d.code<<8 | uint32(d.next())
	}
}

func (d *decoder) bit(p *uint16) uint32 {
	d.norm()
	bound := (d.rng >> 11) * uint32(*p)
	if d.code < bound {
		d.rng = bound
		*p += (2048 - *p) >> 5
		return 0
	}
	d.rng -= bound
	d.code -= bound
	*p -= *p >> 5
	return 1
}

func (d *decoder) direct(n uint) uint32 {
	var r uint32
	for range n {
		d.norm()
		d.rng >>= 1
		r <<= 1
		if d.code >= d.rng {
			d.code -= d.rng
			r |= 1
		}
	}
	return r
}

func (d *decoder) tree(p []uint16, bits uint) uint32 {
	m := uint32(1)
	for range bits {
		m = m<<1 | d.bit(&p[m])
	}
	return m - 1<<bits
}

func (d *decoder) reverse(p []uint16, bits uint) uint32 {
	m, r := uint32(1), uint32(0)
	for i := range bits {
		b := d.bit(&p[m])
		m = m<<1 | b
		r |= b << i
	}
	return r
}

func (d *decoder) length(l *lengths, posState int) int {
	if d.bit(&l.choice) == 0 {
		return 2 + int(d.tree(l.low[posState][:], 3))
	}
	if d.bit(&l.choice2) == 0 {
		return 10 + int(d.tree(l.mid[posState][:], 3))
	}
	return 18 + int(d.tree(l.high[:], 8))
}

// distance decodes the distance of a match of length n.
func (d *decoder) distance(n int) uint32 {
	slot := d.tree(d.posSlot[min(n-2, 3)][:], 6)
	if slot < 4 {
		return slot
	}
	bits := uint(slot>>1) - 1
	dist := (2 | slot&1) << bits
	if slot < endPosModel {
		return dist + d.reverse(d.posSpec[dist-slot:], bits)
	}
	dist += d.direct(bits-alignBits) << alignBits
	return dist + d.reverse(d.align[:], alignBits)
}

// literal decodes a byte.
func (d *decoder) literal() byte {
	var prev byte
	if len(d.buf) > 0 && d.valid > 0 {
		prev = d.buf[len(d.buf)-1]
	}
	low := int(d.valid) & (1<<d.lp - 1)
	probs := d.lit[0x300*(low<<d.lc+int(prev>>(8-d.lc))):]
	sym := uint32(1)
	if d.state >= 7 {
		match := uint32(d.buf[len(d.buf)-int(d.rep[0])-1])
		for sym < 0x100 {
			mb := match >> 7 & 1
			match <<= 1
			b := d.bit(&probs[(1+mb)<<8+sym])
			sym = sym<<1 | b
			if b != mb {
				break
			}
		}
	}
	for sym < 0x100 {
		sym = sym<<1 | d.bit(&probs[sym])
	}
	return byte(sym)
}

// decode decodes until it wrote limit bytes in total. It is true when it
// found the end marker. A match that passes limit is cut there.
func (d *decoder) decode(limit int64) (bool, error) {
	pbMask := 1<<d.pb - 1
	for d.total < limit {
		if len(d.buf)-d.flushed >= flushSize {
			if err := d.flush(); err != nil {
				return false, err
			}
		}
		posState := int(d.valid) & pbMask
		if d.bit(&d.isMatch[d.state][posState]) == 0 {
			if d.state >= 7 && int64(d.rep[0]) >= d.valid {
				return false, fmt.Errorf("%w: a byte after a match that the dictionary lost", ErrCorrupt)
			}
			b := d.literal()
			if err := d.done(); err != nil {
				return false, err
			}
			d.put(b)
			switch {
			case d.state < 4:
				d.state = 0
			case d.state < 10:
				d.state -= 3
			default:
				d.state -= 6
			}
			continue
		}
		var n int
		if d.bit(&d.isRep[d.state]) == 0 {
			n = d.length(&d.matchLen, posState)
			d.state = after(d.state, 7, 10)
			dist := d.distance(n)
			if err := d.done(); err != nil {
				return false, err
			}
			if dist == 0xFFFFFFFF {
				return true, nil
			}
			d.rep = [4]uint32{dist, d.rep[0], d.rep[1], d.rep[2]}
		} else {
			switch {
			case d.bit(&d.isRepG0[d.state]) == 0:
				if d.bit(&d.isRep0Long[d.state][posState]) == 0 {
					n = 1
				}
			case d.bit(&d.isRepG1[d.state]) == 0:
				d.rep[0], d.rep[1] = d.rep[1], d.rep[0]
			case d.bit(&d.isRepG2[d.state]) == 0:
				d.rep = [4]uint32{d.rep[2], d.rep[0], d.rep[1], d.rep[3]}
			default:
				d.rep = [4]uint32{d.rep[3], d.rep[0], d.rep[1], d.rep[2]}
			}
			if n == 1 {
				d.state = after(d.state, 9, 11)
			} else {
				n = d.length(&d.repLen, posState)
				d.state = after(d.state, 8, 11)
			}
			if err := d.done(); err != nil {
				return false, err
			}
		}
		if back := int64(d.rep[0]); back >= d.valid || back >= d.dict {
			return false, fmt.Errorf("%w: a match at byte %d starts %d bytes back", ErrCorrupt, d.total, back+1)
		}
		d.left = max(int64(n)-(limit-d.total), 0)
		for range int64(n) - d.left {
			d.put(d.buf[len(d.buf)-int(d.rep[0])-1])
		}
	}
	return false, nil
}

// done takes the byte that the range coder needs after a symbol. 7z drops the
// last symbol of a stream that does not hold that byte.
func (d *decoder) done() error {
	if d.norm(); d.short {
		return d.cut()
	}
	return nil
}

// cut is the error of a stream that ends too early.
func (d *decoder) cut() error {
	return fmt.Errorf("lzma: decoding byte %d: %w", d.total, io.ErrUnexpectedEOF)
}

// after is the next state after a match: a when the state is one of a
// literal, and b otherwise.
func after(state, a, b uint32) uint32 {
	if state < 7 {
		return a
	}
	return b
}

// Decode decodes the raw LZMA stream src to w, up to size bytes. props holds
// the 5 bytes of the properties. On an error, w has every byte that comes
// before the fault. It returns the bytes of src that it read.
func Decode(w io.Writer, src, props []byte, size int64) (int, error) {
	if len(props) != 5 {
		return 0, fmt.Errorf("%w: %d bytes", ErrProps, len(props))
	}
	dict := int64(props[1]) | int64(props[2])<<8 | int64(props[3])<<16 | int64(props[4])<<24
	d := &decoder{w: w, dict: max(dict, minDict)}
	if err := d.props(props[0]); err != nil {
		return 0, err
	}
	d.reset()
	if err := d.start(src); err != nil {
		return 0, err
	}
	_, err := d.decode(size)
	return d.pos, errors.Join(err, d.flush())
}

// Decode2 decodes the LZMA2 stream src to w, up to size bytes. dict is the
// byte that gives the size of the dictionary. On an error, w has every byte
// that comes before the fault. It returns the bytes of src that it read.
//
// Of a compressed chunk that is cut, 7z decodes nothing in a 7-Zip archive,
// and every byte before the cut in an xz stream, which cut asks for.
func Decode2(w io.Writer, src []byte, dict byte, size int64, cut bool) (int, error) {
	if dict > 40 {
		return 0, fmt.Errorf("%w: a dictionary of kind %d", ErrProps, dict)
	}
	d := &decoder{w: w, dict: 1<<32 - 1, part: cut}
	if dict < 40 {
		d.dict = int64(2|dict&1) << (dict/2 + 11)
	}
	n, err := d.chunks(src, size)
	return n, errors.Join(err, d.flush())
}

// chunks decodes the chunks of LZMA2 in src.
func (d *decoder) chunks(src []byte, size int64) (int, error) {
	needDict, needProps, needState := true, true, true
	pos := 0
	for {
		if pos >= len(src) {
			return pos, d.cut()
		}
		c := src[pos]
		if c == 0 {
			return pos + 1, nil
		}
		if c < 0x80 {
			if c > 2 || c == 2 && needDict {
				return pos, fmt.Errorf("%w: a chunk of kind %#x", ErrCorrupt, c)
			}
			if pos+3 > len(src) {
				return pos, d.cut()
			}
			n := int(src[pos+1])<<8 + int(src[pos+2]) + 1
			pos += 3
			if c == 1 {
				needDict, d.valid = false, 0
			}
			have := src[pos:min(pos+n, len(src))]
			for len(have) > 0 && d.total < size {
				part := have[:min(int64(len(have)), size-d.total)]
				d.buf = append(d.buf, part...)
				d.total += int64(len(part))
				d.valid += int64(len(part))
				have = have[len(part):]
				if err := d.flush(); err != nil {
					return pos, err
				}
			}
			if pos += n; pos > len(src) {
				return len(src), d.cut()
			}
			if d.total >= size {
				return pos, nil
			}
			continue
		}
		head := 5
		if c >= 0xC0 {
			head = 6
		}
		if pos+head > len(src) {
			return pos, d.cut()
		}
		unpacked := int64(c&0x1F)<<16 + int64(src[pos+1])<<8 + int64(src[pos+2]) + 1
		packed := int(src[pos+3])<<8 + int(src[pos+4]) + 1
		if c >= 0xE0 {
			needDict, d.valid = false, 0
		}
		if c >= 0xC0 {
			if err := d.props(src[pos+5]); err != nil {
				return pos, err
			}
			if d.lc+d.lp > 4 {
				return pos, fmt.Errorf("%w: %#x", ErrProps, src[pos+5])
			}
			needProps = false
		}
		if needDict || needProps || c < 0xA0 && needState {
			return pos, fmt.Errorf("%w: a first chunk of kind %#x", ErrCorrupt, c)
		}
		if c >= 0xA0 {
			needState = false
			d.reset()
		}
		if pos += head; pos+packed > len(src) && !d.part {
			return pos, d.cut()
		}
		if err := d.start(src[pos:min(pos+packed, len(src))]); err != nil {
			return pos, err
		}
		end := d.total + unpacked
		marker, err := d.decode(min(end, size))
		if err != nil {
			return pos + d.pos, err
		}
		if marker {
			return pos + d.pos, fmt.Errorf("%w: an end marker in a chunk", ErrCorrupt)
		}
		if d.total < end {
			return pos + d.pos, nil
		}
		// The data of a chunk ends with its last byte, and leaves nothing in
		// the range coder.
		if d.norm(); d.short || d.left > 0 || d.pos != packed || d.code != 0 {
			return pos + d.pos, fmt.Errorf("%w: a chunk that does not end at byte %d", ErrCorrupt, d.total)
		}
		if pos += packed; d.total >= size {
			return pos, nil
		}
	}
}
