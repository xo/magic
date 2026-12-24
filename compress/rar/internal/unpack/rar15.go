// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar13.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74), and changes it: rars pushes the
// output of a member to a writer, and the decoder here is read from.

package unpack

import (
	"errors"
	"hash/crc32"
	"io"
	"math"
)

// table15 is a fixed code. dec holds the first value after each length, and pos
// the first symbol of each length.
type table15 struct {
	start int // The shortest length.
	dec   []uint16
	pos   []uint16
}

var (
	tableL1 = table15{
		2,
		[]uint16{0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff},
		[]uint16{0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32},
	}
	tableL2 = table15{
		3,
		[]uint16{0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff},
		[]uint16{0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36},
	}
	tableHF0 = table15{
		4,
		[]uint16{0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff},
		[]uint16{0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33},
	}
	tableHF1 = table15{
		5,
		[]uint16{0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff},
		[]uint16{0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127},
	}
	tableHF2 = table15{
		5,
		[]uint16{0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff},
		[]uint16{0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0},
	}
	tableHF3 = table15{
		6,
		[]uint16{0x0800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff},
		[]uint16{0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0},
	}
	tableHF4 = table15{
		8,
		[]uint16{0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff},
		[]uint16{0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0},
	}

	shortLen1 = [16]uint8{1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0}
	shortXor1 = [16]uint8{0x00, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0}
	shortLen2 = [16]uint8{2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0}
	shortXor2 = [16]uint8{0x00, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0}
)

const (
	windowSize15 = 1 << 16
	windowMask15 = windowSize15 - 1
	// flushSize15 is the number of bytes to hand on at once. A step writes at
	// most a few hundred bytes, so they never wrap onto themselves.
	flushSize15 = 1 << 15
	// paddingBits15 is the most bits that follow the stream of a member. RAR
	// 1.54 leaves noise in them, and a whole byte of it after a stream that
	// fills its last one.
	paddingBits15 = 8
	// maxEnds15 is the most places where a member may end. A step reads at least
	// one bit, so one can start before each bit of padding, and one after them.
	maxEnds15 = paddingBits15 + 1
	// paddingBytes15 is the most that the steps in the padding write, at 267
	// bytes each.
	paddingBytes15 = paddingBits15 * 267
	unset15        = math.MaxUint32
)

// Decoder15 decodes the members of a RAR 1.3, 1.4 or 1.5 archive. The members
// of a solid archive share one decoder, and each must be read to its end
// before the next one starts.
type Decoder15 struct {
	member
	bits   bitReader
	window *[windowSize15]byte
	state15

	started bool
	// watchAt is the position to look for the padding at: where the packed
	// window refills, and then the last bits of the packed data.
	watchAt int
	tail15  *tail15
}

// state15 is what the steps of a decoder change, other than the window. The
// names follow the reference code.
type state15 struct {
	size      int64
	written   int64
	stepStart int64 // written before the last step.

	ptr     int // Where the next byte goes.
	prevPtr int // ptr before the last step.
	pending int // The newest bytes that were not handed on.
	wrapped bool

	chSet, chSetA, chSetB, chSetC [256]uint16
	nToPl, nToPlB, nToPlC         [256]uint8
	avrPlc, avrPlcB               uint32
	avrLn1, avrLn2, avrLn3        uint32
	maxDist3                      uint32
	nhfb, nlzb                    uint32
	numHuf                        uint32
	buf60                         uint8
	stMode                        bool
	lCount                        uint32
	flagBuf                       uint32
	flagsCnt                      int
	oldDist                       [4]uint32
	oldDistPtr                    int
	lastDist, lastLength          uint32
}

// tail15 is the state before the first step that may only have read padding.
// A later end is reached by taking the steps up to it again.
type tail15 struct {
	saved saved15
	ends  [maxEnds15]end15
	n     int
}

// end15 is a place where a member may end.
type end15 struct {
	written int64
	pos     int // In the packed bits.
}

// saved15 is a state that a decoder can go back to.
type saved15 struct {
	state15
	watchAt int
	window  []byte // The bytes of the window that the next steps overwrite.
}

// Reset starts a member, whose packed data is src.
func (d *Decoder15) Reset(src io.Reader, p Params) {
	d.reset(p.Fits)
	d.bits.reset(src)
	d.started = false
	d.size = p.Size
	d.written, d.stepStart = 0, 0
	d.pending = 0
	d.flagsCnt, d.flagBuf = -2, 0
	d.stMode = false
	d.lCount = 0
	d.watchAt = 0
	d.tail15 = nil
	if d.window == nil {
		d.window = new([windowSize15]byte)
		p.Solid = false
	}
	if p.Solid {
		return
	}
	*d.window = [windowSize15]byte{}
	d.ptr, d.prevPtr, d.wrapped = 0, 0, false
	d.avrPlcB, d.avrLn1, d.avrLn2, d.avrLn3 = 0, 0, 0, 0
	d.numHuf, d.buf60 = 0, 0
	d.avrPlc, d.maxDist3 = 0x3500, 0x2001
	d.nhfb, d.nlzb = 0x80, 0x80
	d.oldDist = [4]uint32{unset15, unset15, unset15, unset15}
	d.oldDistPtr = 0
	d.lastDist, d.lastLength = unset15, 0
	for i := range 256 {
		d.chSet[i] = uint16(i) << 8
		d.chSetA[i] = uint16(i)
		d.chSetB[i] = uint16(i) << 8
		d.chSetC[i] = uint16(uint8(-i)) << 8
	}
	d.nToPl, d.nToPlB, d.nToPlC = [256]uint8{}, [256]uint8{}, [256]uint8{}
	corrHuff(&d.chSetB, &d.nToPlB)
}

// RunOn decodes the rest of the packed data of a member that Read gave to its
// end, and whose checksum does not match. The next solid member starts there,
// if the stream ends cleanly. Call it only for a member without Params.Fits: a
// decoder that has it does this on its own.
func (d *Decoder15) RunOn() {
	d.runOn(0, 0, func(uint32, int64) bool { return false })
}

func (d *Decoder15) next() error {
	if !d.started {
		d.started = true
		if err := d.bits.topUp(); err != nil {
			return err
		}
	}
	d.pending = d.heldBack()
	err := d.decode()
	if err != nil && !errors.Is(err, errEarly) {
		d.tail15 = nil
		d.pending = 0
		return err
	}
	d.ready = d.newest(d.pending, d.pending-d.heldBack())
	if err == nil && d.written >= d.size {
		return io.EOF
	}
	return err
}

// decode takes steps until there are enough bytes to hand on.
func (d *Decoder15) decode() error {
	if d.written >= d.size {
		return nil
	}
	for d.written < d.size && d.pending < flushSize15 {
		if d.bits.pos >= d.watchAt {
			if err := d.watch(); err != nil {
				return err
			}
		}
		d.stepStart = d.written
		d.step()
	}
	if d.written == d.size && d.bits.pastEnd() {
		// The size was reached only by decoding zeros past the end of the data.
		return errEarly
	}
	return nil
}

// heldBack gives the number of the newest bytes that wait for the choice of an
// end.
func (d *Decoder15) heldBack() int {
	if d.tail15 == nil {
		return 0
	}
	return int(d.written - d.tail15.ends[0].written)
}

// newest gives the first n of the newest size bytes of the member. The last
// step may have written more bytes to the window, after them.
func (d *Decoder15) newest(size, n int) [2][]byte {
	past := 0
	if d.written >= d.size {
		past = d.pastSize()
	}
	start := (d.ptr - past - size) & windowMask15
	if start+n <= windowSize15 {
		return [2][]byte{d.window[start : start+n]}
	}
	return [2][]byte{d.window[start:], d.window[:start+n-windowSize15]}
}

// pastSize gives the number of bytes that the last step wrote to the window
// past the declared size.
func (d *Decoder15) pastSize() int {
	if d.written == 0 {
		return 0
	}
	return (d.ptr-d.prevPtr)&windowMask15 - int(d.written-d.stepStart)
}

// watch refills the packed window, and once it holds the end of the data looks
// for the padding from there on.
func (d *Decoder15) watch() error {
	// Bits past the end read as zeros, so the window is refilled well before a
	// read runs short.
	if err := d.bits.topUp(); err != nil {
		return err
	}
	if d.bits.refillAt != drained {
		d.watchAt = d.bits.refillAt
		return nil
	}
	end := d.bits.end
	d.watchAt = max(end-paddingBits15, 0)
	if d.watchAt <= d.bits.pos && d.bits.pos <= end {
		if d.tail15 == nil {
			d.tail15 = &tail15{saved: d.save(paddingBytes15)}
		}
		t := d.tail15
		t.ends[t.n] = end15{written: d.written, pos: d.bits.pos}
		t.n++
	}
	// A step may finish in the zeros past the end, but not start in them. That
	// would decode bytes that the packed data does not hold.
	if d.bits.pos >= end {
		return errEarly
	}
	return nil
}

// save keeps the state, and the next ahead bytes of the window.
func (d *Decoder15) save(ahead int) saved15 {
	s := saved15{state15: d.state15, watchAt: d.watchAt, window: make([]byte, ahead)}
	at := d.ptr & windowMask15
	copy(s.window[copy(s.window, d.window[at:]):], d.window[:])
	return s
}

// restore goes back to a state, since which no more than the bytes that it
// holds were written.
func (d *Decoder15) restore(s *saved15) {
	at := s.ptr & windowMask15
	copy(d.window[:], s.window[copy(d.window[at:], s.window):])
	d.state15, d.watchAt = s.state15, s.watchAt
	d.pending = 0
}

func (d *Decoder15) ends() int {
	if d.tail15 == nil {
		return 0
	}
	return d.tail15.n
}

func (d *Decoder15) held(end int) [2][]byte {
	if d.tail15 == nil {
		return [2][]byte{}
	}
	size := d.heldBack()
	if end == allBytes {
		return d.newest(size, size)
	}
	return d.newest(size, int(d.tail15.ends[end].written-d.tail15.ends[0].written))
}

func (d *Decoder15) endAt(end int) {
	t := d.tail15
	d.tail15 = nil
	d.pending = 0
	if t == nil || end == allBytes {
		return
	}
	d.restore(&t.saved)
	d.bits.pos = t.ends[0].pos
	for range end {
		d.stepStart = d.written
		d.step()
	}
	d.pending = 0
}

// guess gives the first end with nothing but zeros after it. The steps since
// decoded the padding, and the zeros past the end, as if they were data.
func (d *Decoder15) guess() int {
	if d.tail15 != nil {
		for i, e := range d.tail15.ends[:d.tail15.n] {
			if d.bits.endsInZeros(e.pos) {
				return i
			}
		}
	}
	return allBytes
}

// runOn decodes the rest of the packed data into the window only. RAR 1.5 has
// no end marker, so a member whose size is too small would otherwise leave the
// next solid member in the middle of its stream.
//
// If the member fits nowhere, the run-on stays only if it ends cleanly, with
// nothing but the zero bits that pad the last byte. Damage that threw the
// decoder out of step usually ends in another way, and then the declared size
// is the better guess.
func (d *Decoder15) runOn(crc uint32, n int64, fits func(uint32, int64) bool) {
	d.tail15 = nil
	saved := d.save(windowSize15)
	// The bytes of the last step past the size went to the window.
	past := d.pastSize()
	d.size, d.written, d.pending = math.MaxInt64, int64(past), past
	var err error
	for err == nil {
		err = d.decode()
		if err == nil || errors.Is(err, errEarly) {
			for _, b := range d.newest(d.pending, d.pending-d.heldBack()) {
				crc = crc32.Update(crc, crc32.IEEETable, b)
			}
			d.pending = d.heldBack()
		}
	}
	end, ok := allBytes, false
	if errors.Is(err, errEarly) {
		end, ok = d.runOnEnd(crc, n, fits)
	}
	if ok {
		d.endAt(end)
		return
	}
	d.tail15 = nil
	d.restore(&saved)
}

// runOnEnd gives the place where a run-on ended, if there is one.
func (d *Decoder15) runOnEnd(crc uint32, n int64, fits func(uint32, int64) bool) (int, bool) {
	fitsAt := func(end int, written int64) bool {
		crc := crc
		for _, b := range d.held(end) {
			crc = crc32.Update(crc, crc32.IEEETable, b)
		}
		return fits(crc, n+written)
	}
	for i := range d.ends() {
		if fitsAt(i, d.tail15.ends[i].written) {
			return i, true
		}
	}
	if fitsAt(allBytes, d.written) {
		return allBytes, true
	}
	end := d.guess()
	return end, end != allBytes
}

// step decodes one literal or match. It can also only change a mode.
func (d *Decoder15) step() {
	if d.flagsCnt == -2 {
		d.readFlags()
		d.flagsCnt = 8
	}
	if d.prevPtr > d.ptr {
		d.wrapped = true
	}
	d.prevPtr = d.ptr
	if d.stMode {
		d.huffDecode()
		return
	}
	switch {
	case d.flag():
		if d.nlzb > d.nhfb {
			d.longLZ()
		} else {
			d.huffDecode()
		}
	case d.flag(): //nolint:gocritic // each call reads another bit
		if d.nlzb > d.nhfb {
			d.huffDecode()
		} else {
			d.longLZ()
		}
	default:
		d.shortLZ()
	}
}

// flag gives the next flag.
func (d *Decoder15) flag() bool {
	if d.flagsCnt--; d.flagsCnt < 0 {
		d.readFlags()
		d.flagsCnt = 7
	}
	set := d.flagBuf&0x80 != 0
	d.flagBuf = d.flagBuf << 1 & 0xff
	return set
}

// peek16 gives the next 16 bits. The bits past the data are zero.
func (d *Decoder15) peek16() uint32 {
	at := d.bits.pos >> 3
	if at+3 > len(d.bits.data) || d.bits.pos >= d.bits.end {
		return 0
	}
	p := d.bits.data[at : at+3]
	return (uint32(p[0])<<16 | uint32(p[1])<<8 | uint32(p[2])) >> (8 - d.bits.pos&7) & 0xffff
}

func (d *Decoder15) skip(n int) {
	d.bits.pos += n
}

// num reads a number of a fixed code, whose bits are v.
func (d *Decoder15) num(v uint32, t *table15) uint32 {
	v &= 0xfff0
	n, i := t.start, 0
	base := uint32(0)
	for dec := uint32(t.dec[i]); dec <= v; dec = uint32(t.dec[i]) {
		base = dec
		n++
		i++
	}
	d.skip(n)
	return (v-base)>>(16-n) + uint32(t.pos[n])
}

// shortLen gives the length of a code of the short matches. One code of each
// table changes its length.
func (d *Decoder15) shortLen(lens *[16]uint8, varied, i int) uint8 {
	if i == varied {
		return d.buf60 + 3
	}
	return lens[i&15]
}

func (d *Decoder15) shortLZ() {
	d.numHuf = 0
	v := d.peek16()
	if d.lCount == 2 {
		d.skip(1)
		if v >= 0x8000 {
			d.copy(d.lastDist, d.lastLength)
			return
		}
		v = v << 1 & 0xffff
		d.lCount = 0
	}
	v >>= 8
	lens, xors, varied := &shortLen1, &shortXor1, 1
	if d.avrLn1 >= 37 {
		lens, xors, varied = &shortLen2, &shortXor2, 3
	}
	// The tables hold a code for each byte.
	code := 0
	for (v^uint32(xors[code&15]))&^(0xff>>d.shortLen(lens, varied, code)) != 0 {
		code++
	}
	d.skip(int(d.shortLen(lens, varied, code)))

	switch {
	case code == 9:
		d.lCount++
		d.copy(d.lastDist, d.lastLength)
		return
	case code == 14:
		d.lCount = 0
		d.lastLength = d.num(d.peek16(), &tableL2) + 5
		d.lastDist = d.peek16()>>1 | 0x8000
		d.skip(15)
		d.copy(d.lastDist, d.lastLength)
		return
	case code > 9:
		d.lCount = 0
		dist := d.oldDist[(d.oldDistPtr-(code-9))&3]
		length := d.num(d.peek16(), &tableL1) + 2
		if length == 0x101 && code == 10 {
			d.buf60 ^= 1
			return
		}
		if dist > 256 {
			length++
		}
		if dist >= d.maxDist3 {
			length++
		}
		d.match(dist, length)
		return
	}
	d.lCount = 0
	d.avrLn1 += uint32(code)
	d.avrLn1 -= d.avrLn1 >> 4
	place := d.num(d.peek16(), &tableHF2) & 0xff
	dist := d.chSetA[place]
	if place > 0 {
		d.chSetA[place] = d.chSetA[place-1]
		d.chSetA[place-1] = dist
	}
	d.match(uint32(dist)+1, uint32(code)+2)
}

func (d *Decoder15) longLZ() {
	d.numHuf = 0
	if d.nlzb += 16; d.nlzb > 0xff {
		d.nlzb = 0x90
		d.nhfb >>= 1
	}
	oldAvr2 := d.avrLn2
	v := d.peek16()
	var length uint32
	switch {
	case d.avrLn2 >= 122:
		length = d.num(v, &tableL2)
	case d.avrLn2 >= 64:
		length = d.num(v, &tableL1)
	case v < 0x100:
		length = v
		d.skip(16)
	default:
		for v<<length&0x8000 == 0 {
			length++
		}
		d.skip(int(length) + 1)
	}
	d.avrLn2 += length
	d.avrLn2 -= d.avrLn2 >> 5

	table := &tableHF0
	if d.avrPlcB > 0x28ff {
		table = &tableHF2
	} else if d.avrPlcB > 0x6ff {
		table = &tableHF1
	}
	place := d.num(d.peek16(), table)
	d.avrPlcB += place
	d.avrPlcB -= d.avrPlcB >> 8
	dist := moveUp(&d.chSetB, &d.nToPlB, uint8(place), 0xff)
	dist = (dist&0xff00 | d.peek16()>>8) >> 1
	d.skip(7)

	oldAvr3 := d.avrLn3
	if length != 1 && length != 4 {
		if length == 0 && dist <= d.maxDist3 {
			d.avrLn3++
			d.avrLn3 -= d.avrLn3 >> 8
		} else if d.avrLn3 > 0 {
			d.avrLn3--
		}
	}
	length += 3
	if dist >= d.maxDist3 {
		length++
	}
	if dist <= 256 {
		length += 8
	}
	if oldAvr3 > 0xb0 || d.avrPlc >= 0x2a00 && oldAvr2 < 0x40 {
		d.maxDist3 = 0x7f00
	} else {
		d.maxDist3 = 0x2001
	}
	d.match(dist, length)
}

func (d *Decoder15) huffDecode() {
	v := d.peek16()
	table := &tableHF0
	switch {
	case d.avrPlc > 0x75ff:
		table = &tableHF4
	case d.avrPlc > 0x5dff:
		table = &tableHF3
	case d.avrPlc > 0x35ff:
		table = &tableHF2
	case d.avrPlc > 0x0dff:
		table = &tableHF1
	}
	place := d.num(v, table) & 0xff
	if d.stMode {
		if place == 0 && v > 0xfff {
			place = 0x100
		}
		if place == 0 {
			v := d.peek16()
			d.skip(1)
			if v&0x8000 != 0 {
				d.numHuf = 0
				d.stMode = false
				return
			}
			length := uint32(3)
			if v&0x4000 != 0 {
				length = 4
			}
			d.skip(1)
			dist := d.num(d.peek16(), &tableHF2) << 5
			dist |= d.peek16() >> 11
			d.skip(5)
			d.copy(dist, length)
			return
		}
		place--
	} else {
		if d.numHuf >= 16 && d.flagsCnt == 0 {
			d.stMode = true
		}
		d.numHuf++
	}
	d.avrPlc += place
	d.avrPlc -= d.avrPlc >> 8
	if d.nhfb += 16; d.nhfb > 0xff {
		d.nhfb = 0x90
		d.nlzb >>= 1
	}
	d.window[d.ptr] = byte(d.chSet[place] >> 8)
	d.ptr = (d.ptr + 1) & windowMask15
	if d.written < d.size {
		d.written++
		d.pending++
	}
	moveUp(&d.chSet, &d.nToPl, uint8(place), 0xa1)
}

func (d *Decoder15) readFlags() {
	place := d.num(d.peek16(), &tableHF2)
	if place > 0xff {
		return
	}
	d.flagBuf = moveUp(&d.chSetC, &d.nToPlC, uint8(place), 0xff) >> 8
}

// moveUp counts a use of the symbol at a place, and moves it to a place nearer
// to the front. It gives the entry with its new count.
func moveUp(set *[256]uint16, places *[256]uint8, place uint8, most uint32) uint32 {
	for {
		c := uint32(set[place])
		to := places[c&0xff]
		places[c&0xff]++
		if c++; c&0xff == 0 || c&0xff > most {
			corrHuff(set, places)
			continue
		}
		set[place] = set[to]
		set[to] = uint16(c)
		return c
	}
}

// corrHuff starts the counts of a set again.
func corrHuff(set *[256]uint16, places *[256]uint8) {
	for i := range set {
		set[i] = set[i]&0xff00 | uint16(7-i/32)
	}
	*places = [256]uint8{}
	for i := range 7 {
		places[i] = uint8((7 - i) * 32)
	}
}

// match copies a match, and keeps its distance for later ones.
func (d *Decoder15) match(dist, length uint32) {
	d.oldDist[d.oldDistPtr] = dist
	d.oldDistPtr = (d.oldDistPtr + 1) & 3
	d.lastDist, d.lastLength = dist, length
	d.copy(dist, length)
}

// copy writes the bytes of a match. One that starts before the stream writes
// zeros. The bytes past the size of the member go to the window only, for the
// next solid member.
func (d *Decoder15) copy(dist, length uint32) {
	w, at, n := d.window, d.ptr, int(length)
	if !d.wrapped && int64(dist) > int64(at) || dist > windowSize15 || dist == 0 {
		for i := range n {
			w[(at+i)&windowMask15] = 0
		}
	} else {
		src := (at - int(dist)) & windowMask15
		if int(dist) >= n && src+n <= windowSize15 && at+n <= windowSize15 {
			copy(w[at:at+n], w[src:src+n])
		} else {
			for i := range n {
				w[(at+i)&windowMask15] = w[(src+i)&windowMask15]
			}
		}
	}
	d.ptr = (at + n) & windowMask15
	n = int(min(int64(n), d.size-d.written))
	d.pending += n
	d.written += int64(n)
}
