// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar20.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74), and changes it: rars pushes the
// output of a member to a writer, and the decoder here is read from.

package unpack

import (
	"errors"
	"hash/crc32"
	"io"
	"math"

	"github.com/xo/magic/compress/rar/internal/codec"
)

const (
	mainSize20  = 298
	distSize20  = 48
	levelSize20 = 19
	tableSize20 = mainSize20 + distSize20 + lengthSize
	audioSize20 = 257
	maxChannels = 4

	dictSize20 = 1 << 20
	chunk20    = 256 << 10
	// holdSize20 is the most that a history holds: the dictionary, up to a
	// quarter of it that was not dropped yet, and a chunk.
	holdSize20 = dictSize20 + dictSize20/4 + chunk20
	// trimSize20 is how much of the history before the dictionary stays after
	// a member.
	trimSize20  = 64 << 10
	runOnSize20 = 64 << 10

	// The most bits that pad a stream: those of its last byte, and those of a
	// cipher block.
	paddingBits20    = 7
	paddingBitsAES20 = 127
)

// Decoder20 decodes the members of a RAR 2.0 archive. The members of a solid
// archive share one decoder, and each must be read to its end before the next
// one starts.
type Decoder20 struct {
	member
	bits bitReader
	hist history
	state20
	tables tables20

	started   bool
	finishing bool
	encrypted bool
	start     int64 // The positions in the stream where the member starts,
	target    int64 // and where its declared size ends.
	flushed   int64 // The end of the bytes that were handed on.
	end       int64 // The end of the last chunk.
	// watchAt is the position to look for the padding at: where the packed
	// window refills, and then the last bits of the packed data.
	watchAt int
	tails   []tail20 // The places where the member may end.
}

// tables20 holds the codes of the blocks, and the lengths that they came from.
type tables20 struct {
	levels             [audioSize20 * maxChannels]byte
	main, dist, length huffman
	audio              [maxChannels]huffman
}

// state20 is what a step can change, other than the output.
type state20 struct {
	inBlock      bool
	audioBlock   bool
	channels     int
	channel      int
	audio        [maxChannels]audioState
	channelDelta int32
	oldDist      [4]uint32
	lastDist     uint32
	lastLength   int
}

// tail20 is the state at a place where only padding may be left.
type tail20 struct {
	state20
	pos    int64
	bitPos int
}

// audioState predicts the samples of one channel.
type audioState struct {
	k              [5]int32
	d1, d2, d3, d4 int32
	lastDelta      int32
	lastChar       int32
	count          uint32
	dif            [11]uint32
}

// Reset starts a member, whose packed data is src.
func (d *Decoder20) Reset(src io.Reader, p Params) {
	d.reset(p.Fits)
	d.bits.reset(src)
	d.started, d.finishing, d.encrypted = false, false, p.Encrypted
	d.tails = d.tails[:0]
	if !p.Solid || d.channels == 0 {
		d.hist.reset()
		d.state20 = state20{channels: 1, oldDist: [4]uint32{unsetDist, unsetDist, unsetDist, unsetDist}}
		d.tables = tables20{}
	}
	d.start = d.hist.pos()
	d.target = d.start + min(p.Size, math.MaxInt64-d.start)
	d.flushed, d.end = d.start, d.start
}

func (d *Decoder20) next() error {
	if !d.started {
		d.started = true
		if err := d.bits.topUp(); err != nil {
			return err
		}
		if !d.inBlock && d.bits.pos < d.bits.end {
			if err := d.readTables(); err != nil {
				return early20(err)
			}
			d.inBlock = true
		}
	}
	// Keep the dictionary and drop the rest, a quarter of it at a time, so that
	// the moves cost little.
	if d.flushed-dictSize20 >= d.hist.base+dictSize20/4 {
		d.hist.drop(d.flushed - dictSize20)
	}
	if d.finishing {
		d.copyRest(math.MaxInt64)
		d.trim()
		return io.EOF
	}
	if d.hist.pos() < d.target {
		end := min(d.hist.pos()+chunk20, d.target)
		err := d.decode(end)
		if err != nil {
			// Padding need not decode.
			if isInvalid(err) && len(d.tails) > 0 && d.tails[0].pos > d.start {
				err = errEarly
			}
			err = early20(err)
		}
		d.end = min(d.hist.pos(), end)
		if err != nil && !errors.Is(err, errEarly) {
			d.tails = d.tails[:0]
			return err
		}
		held := d.heldAt()
		d.ready[0] = d.hist.raw(d.flushed, held)
		d.flushed = held
		return err
	}
	if err := d.readLastTables(); err != nil && (!isInvalid(err) || len(d.tails) == 0) {
		return err
	}
	if len(d.tails) == 0 {
		// New tables have dropped the ends.
		d.ready[0] = d.hist.raw(d.flushed, d.end)
		d.flushed = d.end
	}
	d.finishing = true
	return nil
}

// early20 turns the end of the packed data into errEarly.
func early20(err error) error {
	if errors.Is(err, codec.ErrTruncated) {
		return errEarly
	}
	return err
}

// heldAt gives the position of the first byte that is held back.
func (d *Decoder20) heldAt() int64 {
	if len(d.tails) > 0 {
		return d.tails[0].pos
	}
	return d.end
}

func (d *Decoder20) ends() int {
	return len(d.tails)
}

func (d *Decoder20) held(end int) [2][]byte {
	switch {
	case len(d.tails) == 0:
		return [2][]byte{}
	case end == allBytes:
		return [2][]byte{d.hist.raw(d.tails[0].pos, d.end)}
	}
	return [2][]byte{d.hist.raw(d.tails[0].pos, d.tails[end].pos)}
}

func (d *Decoder20) endAt(end int) {
	if end != allBytes {
		t := &d.tails[end]
		d.hist.n = int(t.pos - d.hist.base)
		d.hist.restLen = 0
		d.state20 = t.state20
	}
	d.tails = d.tails[:0]
}

func (d *Decoder20) guess() int {
	return allBytes
}

// runOn decodes the rest of the packed data into the history only. RAR 2.0 has
// no end marker, so a member whose size is too small would otherwise leave the
// next solid member in the middle of its stream.
//
// If the member fits nowhere, the run-on stays only if it ends cleanly, with
// nothing but the zero bits that pad the last byte. Damage that threw the
// decoder out of step usually ends in another way, and then the declared size
// is the better guess. The zeros of a cipher block do not count, because any
// stream ends cleanly in those.
func (d *Decoder20) runOn(crc uint32, n int64, fits func(uint32, int64) bool) {
	d.tails = d.tails[:0]
	from := max(d.hist.n-dictSize20, 0)
	savedBytes := append([]byte(nil), d.hist.buf[from:d.hist.n]...)
	savedHist, savedState, savedTables := d.hist, d.state20, d.tables
	// The bytes of the last match past the declared size are in the history.
	declared, checked := d.end, d.end
	for {
		err := d.decode(d.hist.pos() + runOnSize20)
		ready := d.hist.pos()
		if len(d.tails) > 0 {
			ready = d.tails[0].pos
		}
		crc = crc32.Update(crc, crc32.IEEETable, d.hist.raw(checked, ready))
		checked = ready
		if err != nil {
			break
		}
		if checked-dictSize20 >= d.hist.base+dictSize20/4 {
			d.hist.drop(checked - dictSize20)
		}
	}
	end := allBytes
	for i := range d.tails {
		pos := d.tails[i].pos
		if fits(crc32.Update(crc, crc32.IEEETable, d.hist.raw(checked, pos)), n+pos-declared) {
			end = i
			break
		}
	}
	if end == allBytes {
		for i := range d.tails {
			if d.bits.endsInZeros(d.tails[i].bitPos) {
				end = i
				break
			}
		}
	}
	if end != allBytes {
		d.endAt(end)
		d.trim()
		return
	}
	d.tails = d.tails[:0]
	buf := d.hist.buf
	d.hist, d.state20, d.tables = savedHist, savedState, savedTables
	d.hist.buf, d.hist.base = buf, savedHist.base+int64(from)
	d.hist.n = copy(buf, savedBytes)
}

// trim drops history after a member, but not on each of many small ones.
func (d *Decoder20) trim() {
	if d.hist.n-dictSize20 < trimSize20 {
		return
	}
	// The member may still go back to its first end.
	at := d.hist.pos()
	if len(d.tails) > 0 {
		at = d.tails[0].pos
	}
	if at -= dictSize20; at > d.hist.base {
		d.hist.drop(at)
	}
}

// watch refills the packed window, and once it holds the end of the data looks
// for the padding from there on.
func (d *Decoder20) watch() error {
	if err := d.bits.topUp(); err != nil {
		return err
	}
	if d.bits.refillAt != drained {
		d.watchAt = d.bits.refillAt
		return nil
	}
	padding := paddingBits20
	if d.encrypted {
		padding = paddingBitsAES20
	}
	if d.bits.end <= d.bits.pos+padding {
		d.tails = append(d.tails, tail20{state20: d.state20, pos: d.hist.pos(), bitPos: d.bits.pos})
	}
	d.watchAt = max(d.bits.end-padding, 0)
	return nil
}

// decode decodes up to the position target.
func (d *Decoder20) decode(target int64) error {
	d.hist.room(int(target-d.hist.pos()), holdSize20)
	for d.hist.pos() < target {
		d.copyRest(target)
		if d.hist.pos() >= target {
			break
		}
		if err := d.bits.topUp(); err != nil {
			return err
		}
		if !d.inBlock {
			if err := d.readTables(); err != nil {
				return err
			}
			d.inBlock = true
		}
		// topUp may have moved the packed window.
		d.watchAt = 0
		decode := d.decodeLZ
		if d.audioBlock {
			decode = d.decodeAudio
		}
		if err := decode(int(target - d.hist.base)); err != nil {
			return err
		}
	}
	return nil
}

// copyRest goes on with a match that the last chunk stopped.
func (d *Decoder20) copyRest(target int64) {
	h := &d.hist
	if h.restLen == 0 {
		return
	}
	n := int(min(int64(h.restLen), target-h.pos()))
	h.room(n, holdSize20)
	h.copy(h.restDist, n, h.restZero)
	h.restLen -= n
}

func (d *Decoder20) readTables() error {
	if d.bits.end-d.bits.pos < 16 {
		return codec.ErrTruncated
	}
	head := d.bits.peek() >> 48
	d.audioBlock = head&0x8000 != 0
	keep := head&0x4000 != 0
	d.bits.pos += 2
	t := &d.tables
	// Padding can read as the end of a block, and then as tables that do not
	// parse. An end before it still needs the old ones.
	if !keep && len(d.tails) == 0 {
		t.levels = [len(t.levels)]byte{}
	}
	size := tableSize20
	if d.audioBlock {
		d.channels = int(head>>12&3) + 1
		if d.channel >= d.channels {
			d.channel = 0
		}
		d.bits.pos += 2
		size = audioSize20 * d.channels
	}

	var lengths [levelSize20]byte
	for i := range lengths {
		v, err := d.bits.bits(4)
		if err != nil {
			return err
		}
		lengths[i] = byte(v)
	}
	var code huffman
	if err := code.set(lengths[:]); err != nil {
		return err
	}
	var levels [len(t.levels)]byte
	pos := 0
	for pos < size {
		symbol, err := code.decodeBitwise(&d.bits)
		if err != nil {
			return err
		}
		if symbol < 16 {
			levels[pos] = byte(symbol)
			if keep {
				levels[pos] = (t.levels[pos] + byte(symbol)) & 15
			}
			pos++
			continue
		}
		v, base, width := byte(0), 3, 3
		switch symbol {
		case 16:
			if pos == 0 {
				return errRepeatLength
			}
			v, width = levels[pos-1], 2
		case 18:
			base, width = 11, 7
		}
		more, err := d.bits.bits(width)
		if err != nil {
			return err
		}
		pos = fill(levels[:], pos, base+int(more), v)
	}

	// An end keeps no tables, so it cannot come before new ones.
	d.tails = d.tails[:0]
	if !keep {
		t.levels = [len(t.levels)]byte{}
	}
	// A block replaces only the lengths that it read, a run past the table
	// included. The later channels of an audio block before it stay.
	copy(t.levels[:pos], levels[:pos])
	if d.audioBlock {
		for i := range d.channels {
			if err := t.audio[i].set(t.levels[i*audioSize20 : (i+1)*audioSize20]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := t.main.set(t.levels[:mainSize20]); err != nil {
		return err
	}
	if err := t.dist.set(t.levels[mainSize20 : mainSize20+distSize20]); err != nil {
		return err
	}
	return t.length.set(t.levels[mainSize20+distSize20 : tableSize20])
}

// readLastTables reads the tables that can follow the last byte of a member.
// They are for the next solid member.
func (d *Decoder20) readLastTables() error {
	if err := d.bits.topUp(); err != nil {
		return err
	}
	if (d.bits.end-d.bits.pos&^7)>>3 < 5 {
		return nil
	}
	start := d.bits.pos
	var symbol, last int
	var err error
	if d.audioBlock {
		code := &d.tables.audio[d.channel]
		if !code.full {
			return nil
		}
		last = 256
		symbol, err = code.decodeBitwise(&d.bits)
	} else {
		if !d.tables.main.full {
			return nil
		}
		last = 269
		symbol, err = d.tables.main.decode(&d.bits)
	}
	if err != nil {
		return err
	}
	if symbol != last {
		// It stays unread, for runOn.
		d.bits.pos = start
		return nil
	}
	err = d.readTables()
	if err == nil {
		d.inBlock = true
	}
	if errors.Is(err, codec.ErrTruncated) {
		// The tables only feed the next member, so cut ones do not fail this one.
		return nil
	}
	return err
}

// decodeLZ decodes symbols until the history holds limit bytes, or the block
// ends.
func (d *Decoder20) decodeLZ(limit int) error {
	b, h, t := &d.bits, &d.hist, &d.tables
	for h.n < limit {
		if b.pos >= d.watchAt {
			if err := d.watch(); err != nil {
				return err
			}
		}
		v := b.peek()
		symbol, n := t.main.lookup(v)
		left := b.end - b.pos - n
		if n == 0 || left < 0 {
			return t.main.fault(b.end - b.pos)
		}
		b.pos += n
		if symbol < 256 {
			h.buf[h.n] = byte(symbol)
			h.n++
			continue
		}
		v <<= n
		var dist uint32
		var length int
		switch {
		case symbol == 256:
			if d.lastLength == 0 {
				continue
			}
			dist, length = d.lastDist, d.lastLength
		case symbol <= 260:
			dist = d.oldDist[symbol-257]
			slot, err := t.length.decodeBitwise(b)
			if err != nil {
				return err
			}
			more, err := b.bits(int(lengthBits[slot]))
			if err != nil {
				return err
			}
			length = int(lengthBase[slot]) + 2 + int(more)
			// A distance that was never set passes each of these, as in unrar.
			if dist >= 0x101 {
				length++
			}
			if dist >= 0x2000 {
				length++
			}
			if dist >= 0x40000 {
				length++
			}
		case symbol <= 268:
			slot := symbol - 261
			width := int(shortBits[slot])
			if width > left {
				return codec.ErrTruncated
			}
			b.pos += width
			dist = uint32(shortBase[slot]) + 1 + uint32(v>>(64-width))
			length = 2
		case symbol == 269:
			d.inBlock = false
			return nil
		default:
			slot := symbol - 270
			width := int(lengthBits[slot])
			if width > left {
				return codec.ErrTruncated
			}
			b.pos += width
			length = int(lengthBase[slot]) + 3 + int(v>>1>>(63-width))
			slot, err := t.dist.decodeBitwise(b)
			if err != nil {
				return err
			}
			more, err := b.bits(int(distBits[slot]))
			if err != nil {
				return err
			}
			dist = distBase[slot] + 1 + more
			if dist >= 0x2000 {
				length++
			}
			if dist >= 0x40000 {
				length++
			}
		}
		d.oldDist = [4]uint32{dist, d.oldDist[0], d.oldDist[1], d.oldDist[2]}
		d.lastDist, d.lastLength = dist, length

		// A match that starts before the stream writes zeros, all of it. The
		// longest other distance is that of the dictionary, which is held.
		zero := int64(dist) > h.pos()
		now := min(length, limit-h.n)
		h.copy(dist, now, zero)
		if now < length {
			h.restLen, h.restDist, h.restZero = length-now, dist, zero
		}
	}
	return nil
}

// decodeAudio decodes samples until the history holds limit bytes, or the
// block ends.
func (d *Decoder20) decodeAudio(limit int) error {
	for d.hist.n < limit {
		if d.bits.pos >= d.watchAt {
			if err := d.watch(); err != nil {
				return err
			}
		}
		symbol, err := d.tables.audio[d.channel].decodeBitwise(&d.bits)
		if err != nil {
			return err
		}
		if symbol == 256 {
			d.inBlock = false
			return nil
		}
		d.hist.put(d.sample(byte(symbol)))
		if d.channel++; d.channel == d.channels {
			d.channel = 0
		}
	}
	return nil
}

func abs(v int32) uint32 {
	if v < 0 {
		return uint32(-v)
	}
	return uint32(v)
}

// sample gives the next byte of the current channel.
func (d *Decoder20) sample(delta byte) byte {
	s := &d.audio[d.channel]
	s.count++
	s.d4 = s.d3
	s.d3 = s.d2
	s.d2 = s.lastDelta - s.d1
	s.d1 = s.lastDelta
	predicted := 8*s.lastChar + s.k[0]*s.d1 + s.k[1]*s.d2 + s.k[2]*s.d3 + s.k[3]*s.d4 + s.k[4]*d.channelDelta
	c := byte(predicted>>3) - delta

	v := int32(int8(delta)) << 3
	s.dif[0] += abs(v)
	s.dif[1] += abs(v - s.d1)
	s.dif[2] += abs(v + s.d1)
	s.dif[3] += abs(v - s.d2)
	s.dif[4] += abs(v + s.d2)
	s.dif[5] += abs(v - s.d3)
	s.dif[6] += abs(v + s.d3)
	s.dif[7] += abs(v - s.d4)
	s.dif[8] += abs(v + s.d4)
	s.dif[9] += abs(v - d.channelDelta)
	s.dif[10] += abs(v + d.channelDelta)

	d.channelDelta = int32(int8(c - byte(s.lastChar)))
	s.lastDelta = d.channelDelta
	s.lastChar = int32(c)
	if s.count&31 == 0 {
		adapt(s.k[:], s.dif[:])
	}
	return c
}

// adapt changes the one of the factors that would have made the smallest
// errors, and clears the sums of the errors. Two sums belong to each factor:
// one for a smaller value and one for a larger.
func adapt(k []int32, dif []uint32) {
	best := 0
	for i, v := range dif {
		if v < dif[best] {
			best = i
		}
	}
	clear(dif)
	if best == 0 {
		return
	}
	f := &k[(best-1)/2]
	if best&1 == 1 {
		if *f >= -16 {
			*f--
		}
	} else if *f < 16 {
		*f++
	}
}
