// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar29.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74), and changes it: rars pushes the
// output of a member to a writer, and the decoder here is read from.

package unpack

import (
	"errors"
	"io"
	"math"

	"github.com/xo/magic/compress/rar/internal/codec"
	"github.com/xo/magic/compress/rar/internal/ppmd"
)

const (
	mainSize29  = 299
	distSize29  = 60
	lowSize29   = 17
	levelSize29 = 20
	tableSize29 = mainSize29 + distSize29 + lowSize29 + lengthSize

	dictSize29 = 4 << 20
	chunk29    = 1 << 20
	// holdSize29 is the most that a history holds: the dictionary, up to a
	// quarter of it that was not dropped yet, and a chunk.
	holdSize29 = dictSize29 + dictSize29/4 + chunk29
)

// The limits of the records of filters.
const (
	maxGlobal   = vmGlobalSize - vmSystemSize
	maxVMCode   = 64 << 10
	maxPrograms = 8193
	maxFilters  = 8193
)

var (
	errDistance      = corrupt("the distance of a match is out of range")
	errPPMdCommand   = corrupt("a command of a PPMd block is invalid")
	errPastSize      = corrupt("the stream goes on past the size of the member")
	errProgramIndex  = corrupt("a filter names a program that does not exist")
	errFilterSize    = corrupt("the block of a filter is too large")
	errFilterRange   = corrupt("a filter reaches past the end of the member")
	errFilterOverlap = corrupt("two filters overlap in part")
	errPrograms      = corrupt("there are too many filter programs")
	errFilters       = corrupt("there are too many filters")
	errNoCode        = corrupt("a filter program is empty")
	errCodeSize      = corrupt("a filter program is too large")
	errGlobalSize    = corrupt("the global data of a filter is too large")
)

// Decoder29 decodes the members of a RAR 2.9 to 4.x archive. The members of a
// solid archive share one decoder, and each must be read to its end before the
// next one starts.
type Decoder29 struct {
	member
	bits bitReader
	hist history

	levels                  [tableSize29]byte
	main, dist, low, length huffman
	oldDist                 [4]uint32
	lastDist                uint32
	lastLength              int
	lastLow                 uint32
	lowRepeats              int

	inBlock   bool
	ppmdBlock bool
	endMarker bool // The marker of the end of the member was read.
	model     *ppmd.Model
	escape    byte

	vm          *VMBudget
	work        vmWork
	machine     *machine
	programs    []program
	lastProgram int
	filters     []filter
	vmBits      bitReader
	filtered    []byte // The output of a range with filters.
	block       []byte // The bytes of one filter.
	spare       []byte

	started   bool
	start     int64 // The positions in the stream where the member starts,
	target    int64 // and where its declared size ends.
	chunkEnd  int64
	flushed   int64 // The end of the bytes that were handed on.
	trim      bool  // The bytes before flushed can go.
	nextError error // The error for the next call of next.
}

// program is a filter program that a record defined.
type program struct {
	kind      filterKind
	code      *vmProgram // The code, for filterVM.
	blockSize uint32
	count     uint32 // How often a later record used it.
	globals   []byte
}

// filter is a change to n bytes of output from the position start.
type filter struct {
	program int
	start   int64
	n       int64
	regs    [7]uint32
	globals []byte
}

func (f *filter) end() int64 {
	return f.start + f.n
}

// Reset starts a member, whose packed data is src.
func (d *Decoder29) Reset(src io.Reader, p Params) {
	d.reset(p.Fits)
	d.bits.reset(src)
	d.vm = p.VM
	if !p.Solid || d.escape == 0 && d.lastDist == 0 {
		d.hist.reset()
		d.levels = [tableSize29]byte{}
		d.oldDist = [4]uint32{unsetDist, unsetDist, unsetDist, unsetDist}
		d.lastDist, d.lastLength = unsetDist, 0
		d.lastLow, d.lowRepeats = 0, 0
		d.inBlock, d.ppmdBlock = false, false
		if d.model != nil {
			d.model.Forget()
		}
		d.escape = 2
		clear(d.programs)
		d.programs, d.lastProgram = d.programs[:0], 0
	}
	// Filters do not pass the end of a member, even in a solid stream. The
	// programs stay, because a later record can name them.
	d.dropFilters()
	d.endMarker = false
	d.work = vmWork{granted: vmMemberFloor}
	d.started, d.trim, d.nextError = false, false, nil
	d.start = d.hist.pos()
	d.flushed = d.start
	d.target = d.start + min(p.Size, math.MaxInt64-d.start)
}

func (d *Decoder29) dropFilters() {
	clear(d.filters)
	d.filters = d.filters[:0]
}

func (d *Decoder29) ends() int                                     { return 0 }
func (d *Decoder29) held(int) [2][]byte                            { return [2][]byte{} }
func (d *Decoder29) endAt(int)                                     {}
func (d *Decoder29) guess() int                                    { return allBytes }
func (d *Decoder29) runOn(uint32, int64, func(uint32, int64) bool) {}

func (d *Decoder29) next() error {
	if d.nextError != nil {
		return d.nextError
	}
	if !d.started {
		d.started = true
		if err := d.bits.topUp(); err != nil {
			return err
		}
		// An empty solid member still has the head and the end of a block.
		if d.target == d.start && !d.inBlock && d.bits.end > 0 {
			if err := d.readTables(); err != nil {
				return err
			}
			d.inBlock = true
		}
		d.setChunk()
	}
	if d.trim {
		d.trim = false
		d.trimHistory(d.flushed)
		d.setChunk()
	}
	for d.flushed < d.target {
		err := d.decode(d.chunkEnd)
		if err != nil && !errors.Is(err, errEarly) {
			return err
		}
		end := d.chunkEnd
		if err != nil {
			// The stream holds no more of this member. Hand on what it did hold.
			end = d.hist.pos()
			d.nextError = err
		}
		safe, rangeErr := d.safeEnd(end)
		if rangeErr != nil {
			return rangeErr
		}
		if safe > d.flushed {
			if d.ready[0], rangeErr = d.output(d.flushed, safe); rangeErr != nil {
				d.nextError = nil
				return rangeErr
			}
			d.flushed = safe
			d.trim = true
			return nil
		}
		if err != nil {
			return err
		}
		d.setChunk()
	}
	// The bytes of the last match past the declared size go to the history only.
	d.copyRest(math.MaxInt64)
	if err := d.finishMember(); err != nil {
		// The stream goes on past the declared size, as it does after damage that
		// made it decode to more bytes. The member has failed, but the next solid
		// one starts from the state at the end marker of this one.
		d.runToMarker()
		return err
	}
	return io.EOF
}

func (d *Decoder29) setChunk() {
	d.chunkEnd = d.target
	if pos := d.hist.pos(); d.target-pos > chunk29 {
		d.chunkEnd = pos + chunk29
	}
}

// runToMarker decodes into the history only, until the end marker of the
// member or the first error.
func (d *Decoder29) runToMarker() {
	for {
		pos := d.hist.pos()
		err := d.decode(pos + chunk29)
		d.trimHistory(d.hist.pos())
		if err != nil || d.hist.pos() == pos {
			break
		}
	}
	// Nothing of this member may reach the output of the next one.
	d.copyRest(math.MaxInt64)
}

// trimHistory drops the bytes before the dictionary that were handed on, a
// quarter of the dictionary at a time.
func (d *Decoder29) trimHistory(flushed int64) {
	keep := min(d.hist.pos()-dictSize29, flushed)
	if keep-d.hist.base < dictSize29/4 {
		return
	}
	d.hist.drop(keep)
	d.keepFilters(func(f *filter) bool { return f.end() > keep })
}

// keepFilters drops the filters that keep refuses.
func (d *Decoder29) keepFilters(keep func(*filter) bool) {
	n := 0
	for i := range d.filters {
		if keep(&d.filters[i]) {
			d.filters[n] = d.filters[i]
			n++
		}
	}
	clear(d.filters[n:])
	d.filters = d.filters[:n]
}

// decode decodes up to the position target.
func (d *Decoder29) decode(target int64) error {
	d.hist.room(int(target-d.hist.pos()), holdSize29)
	for d.hist.pos() < target {
		d.copyRest(target)
		if d.hist.pos() >= target {
			break
		}
		// After the end marker the bits are padding, or those of the next member.
		if d.endMarker {
			return errEarly
		}
		if !d.inBlock {
			if err := d.bits.topUp(); err != nil {
				return err
			}
			if err := d.readTables(); err != nil {
				return err
			}
			d.inBlock = true
		}
		decode := d.decodeLZ
		if d.ppmdBlock {
			decode = d.decodePPMd
		}
		if err := decode(int(target - d.hist.base)); err != nil {
			return err
		}
	}
	return nil
}

func (d *Decoder29) readTables() error {
	d.bits.align()
	if d.bits.pos >= d.bits.end {
		return codec.ErrTruncated
	}
	if d.bits.peek()>>63 != 0 {
		first, err := d.bits.ReadByte()
		if err != nil {
			return err
		}
		if d.model == nil {
			d.model = new(ppmd.Model)
		}
		if err := d.model.Init(first, &d.bits, &d.escape); err != nil {
			return err
		}
		d.ppmdBlock = true
		return nil
	}
	d.ppmdBlock = false
	keep := d.bits.peek()>>62 != 0
	d.bits.pos += 2
	d.lastLow, d.lowRepeats = 0, 0
	if !keep {
		d.levels = [tableSize29]byte{}
	}

	var lengths [levelSize29]byte
	for i := 0; i < len(lengths); i++ {
		v, err := d.bits.bits(4)
		if err != nil {
			return err
		}
		if v == 15 {
			zeros, err := d.bits.bits(4)
			if err != nil {
				return err
			}
			if zeros != 0 {
				i += int(zeros) + 1
				continue
			}
		}
		lengths[i] = byte(v)
	}
	var code huffman
	if err := code.set(lengths[:]); err != nil {
		return err
	}
	var levels [tableSize29]byte
	for pos := 0; pos < len(levels); {
		symbol, err := code.decode(&d.bits)
		if err != nil {
			return err
		}
		if symbol < 16 {
			levels[pos] = (d.levels[pos] + byte(symbol)) & 15
			pos++
			continue
		}
		v := byte(0)
		if symbol < 18 {
			if pos == 0 {
				return errRepeatLength
			}
			v = levels[pos-1]
		}
		base, width := 3, 3
		if symbol&1 == 1 {
			base, width = 11, 7
		}
		more, err := d.bits.bits(width)
		if err != nil {
			return err
		}
		pos = fill(levels[:], pos, base+int(more), v)
	}
	d.levels = levels
	const (
		distAt   = mainSize29
		lowAt    = distAt + distSize29
		lengthAt = lowAt + lowSize29
	)
	if err := d.main.set(levels[:distAt]); err != nil {
		return err
	}
	if err := d.dist.set(levels[distAt:lowAt]); err != nil {
		return err
	}
	if err := d.low.set(levels[lowAt:lengthAt]); err != nil {
		return err
	}
	return d.length.set(levels[lengthAt:])
}

// decodeLZ decodes symbols until the history holds limit bytes, or the block
// ends.
func (d *Decoder29) decodeLZ(limit int) error {
	b, h := &d.bits, &d.hist
	for h.n < limit {
		if b.pos >= b.refillAt {
			if err := b.refill(); err != nil {
				return err
			}
		}
		v := b.peek()
		symbol, n := d.main.lookup(v)
		left := b.end - b.pos - n
		if n == 0 || left < 0 {
			return d.main.fault(b.end - b.pos)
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
		case symbol > 270:
			slot := symbol - 271
			width := int(lengthBits[slot])
			if width > left {
				return codec.ErrTruncated
			}
			b.pos += width
			length = int(lengthBase[slot]) + 3 + int(v>>1>>(63-width))
			var err error
			if dist, err = d.readDistance(); err != nil {
				return err
			}
			if dist >= 0x2000 {
				length++
			}
			if dist >= 0x40000 {
				length++
			}
			d.oldDist = [4]uint32{dist, d.oldDist[0], d.oldDist[1], d.oldDist[2]}
		case symbol > 262:
			slot := symbol - 263
			width := int(shortBits[slot])
			if width > left {
				return codec.ErrTruncated
			}
			b.pos += width
			dist = uint32(shortBase[slot]) + 1 + uint32(v>>(64-width))
			length = 2
			d.oldDist = [4]uint32{dist, d.oldDist[0], d.oldDist[1], d.oldDist[2]}
		case symbol > 258:
			i := symbol - 259
			dist = d.oldDist[i]
			slot, err := d.length.decode(b)
			if err != nil {
				return err
			}
			more, err := b.bits(int(lengthBits[slot]))
			if err != nil {
				return err
			}
			length = int(lengthBase[slot]) + 2 + int(more)
			copy(d.oldDist[1:i+1], d.oldDist[:i])
			d.oldDist[0] = dist
		case symbol == 258:
			if d.lastLength == 0 {
				continue
			}
			dist, length = d.lastDist, d.lastLength
		case symbol == 257:
			if err := d.readFilter(b.ReadByte); err != nil {
				return err
			}
			continue
		default:
			_, err := d.readEndOfBlock()
			return err
		}
		d.lastDist, d.lastLength = dist, length
		if dist < uint32(min(h.n, dictSize29)) && length <= limit-h.n {
			copyMatch(h.buf, h.n, int(dist), length)
			h.n += length
			continue
		}
		if err := d.copy(dist, length, limit); err != nil {
			return err
		}
	}
	return nil
}

// readDistance reads the distance of a match.
func (d *Decoder29) readDistance() (uint32, error) {
	b := &d.bits
	slot, err := d.dist.decode(b)
	if err != nil {
		return 0, err
	}
	dist, width := distBase[slot]+1, int(distBits[slot])
	if slot <= 9 {
		more, err := b.bits(width)
		return dist + more, err
	}
	high, err := b.bits(width - 4)
	if err != nil {
		return 0, err
	}
	dist += high << 4
	if d.lowRepeats > 0 {
		d.lowRepeats--
		return dist + d.lastLow, nil
	}
	low, err := d.low.decode(b)
	if err != nil {
		return 0, err
	}
	if low == 16 {
		d.lowRepeats = 15
	} else {
		d.lastLow = uint32(low)
	}
	return dist + d.lastLow, nil
}

// copy adds the bytes of a match, up to limit. The rest waits for copyRest.
func (d *Decoder29) copy(dist uint32, length, limit int) error {
	h := &d.hist
	// A match that starts before the stream writes zeros, all of it.
	zero := dist == unsetDist || int64(dist) > h.pos()
	now := min(length, limit-h.n)
	if now > 0 {
		// A longer distance is refused even if its bytes are still held.
		if !zero && (dist == 0 || dist > dictSize29 || int(dist) > h.n) {
			return errDistance
		}
		h.copy(dist, now, zero)
	}
	if now < length {
		h.restLen, h.restDist, h.restZero = length-now, dist, zero
	}
	return nil
}

// copyPast adds the bytes of a match past the declared size of the member.
func (d *Decoder29) copyPast(dist uint32, length int) error {
	d.hist.room(length, holdSize29)
	return d.copy(dist, length, math.MaxInt)
}

// copyRest goes on with a match that the last chunk stopped.
func (d *Decoder29) copyRest(target int64) {
	h := &d.hist
	if h.restLen == 0 {
		return
	}
	n := int(min(int64(h.restLen), target-h.pos()))
	h.room(n, holdSize29)
	h.copy(h.restDist, n, h.restZero)
	h.restLen -= n
}

// readEndOfBlock reads what follows a block, and tells whether the member ends
// there.
func (d *Decoder29) readEndOfBlock() (bool, error) {
	sameFile, err := d.bits.bits(1)
	if err != nil {
		return false, err
	}
	if sameFile != 0 {
		d.inBlock = false
		return false, nil
	}
	newTables, err := d.bits.bits(1)
	if err != nil {
		return false, err
	}
	d.inBlock = newTables == 0
	d.endMarker = true
	return true, nil
}

// ppmdByte reads a symbol of the PPMd model.
func (d *Decoder29) ppmdByte() (byte, error) {
	return d.model.Decode(&d.bits)
}

// decodePPMd decodes symbols until the history holds limit bytes, or the block
// ends.
func (d *Decoder29) decodePPMd(limit int) error {
	h := &d.hist
	for h.n < limit {
		if err := d.bits.topUp(); err != nil {
			return err
		}
		c, err := d.ppmdByte()
		if err != nil {
			return err
		}
		if c != d.escape {
			h.put(c)
			continue
		}
		if c, err = d.ppmdByte(); err != nil {
			return err
		}
		switch c {
		case 0:
			d.inBlock = false
			return nil
		case 1:
			h.put(d.escape)
		case 2:
			// The next member starts with the head of a block.
			d.inBlock = false
			return errEarly
		case 3:
			err = d.readFilterPPMd()
		case 4, 5:
			var dist uint32
			var length int
			if dist, length, err = d.readMatchPPMd(c); err == nil {
				err = d.copy(dist, length, limit)
			}
		default:
			err = errPPMdCommand
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// readMatchPPMd reads the match of the command 4 or 5.
func (d *Decoder29) readMatchPPMd(command byte) (dist uint32, length int, err error) {
	if command == 5 {
		c, err := d.ppmdByte()
		return 1, int(c) + 4, err
	}
	var v uint32
	for range 4 {
		c, err := d.ppmdByte()
		if err != nil {
			return 0, 0, err
		}
		v = v<<8 | uint32(c)
	}
	return v>>8 + 2, int(v&0xff) + 32, nil
}

// readFilterPPMd reads the record of a filter in a PPMd block. The model can
// spend several packed bytes on each byte of it.
func (d *Decoder29) readFilterPPMd() error {
	return d.readFilter(func() (byte, error) {
		if err := d.bits.topUp(); err != nil {
			return 0, err
		}
		return d.ppmdByte()
	})
}

// finishMember reads the end of a member whose bytes are all there.
func (d *Decoder29) finishMember() error {
	for {
		if err := d.bits.topUp(); err != nil {
			return err
		}
		finish := d.finishLZ
		if d.ppmdBlock {
			finish = d.finishPPMd
		}
		if done, err := finish(); done || err != nil {
			return err
		}
	}
}

func (d *Decoder29) finishPPMd() (bool, error) {
	c, err := d.ppmdByte()
	if err != nil {
		return false, err
	}
	// The bytes past the declared size go to the history, so that the decoder
	// stays in step with the stream.
	if c != d.escape {
		d.hist.room(1, holdSize29)
		d.hist.put(c)
		return false, errPastSize
	}
	if c, err = d.ppmdByte(); err != nil {
		return false, err
	}
	switch c {
	case 0:
		d.inBlock = false
		if err := d.readTables(); err != nil {
			return false, err
		}
		d.inBlock = true
		return false, nil
	case 1:
		d.hist.room(1, holdSize29)
		d.hist.put(d.escape)
	case 2:
		d.inBlock = false
		return true, nil
	case 3:
		// The record of a filter can follow the last byte.
		return false, d.readFilterPPMd()
	case 4, 5:
		dist, length, err := d.readMatchPPMd(c)
		if err != nil {
			return false, err
		}
		if err := d.copyPast(dist, length); err != nil {
			return false, err
		}
	}
	return false, errPastSize
}

func (d *Decoder29) finishLZ() (bool, error) {
	// A member may end in zeros, with no end of block. Some writers add whole
	// bytes of them.
	if !d.inBlock {
		return true, nil
	}
	if zeros, err := d.restIsZero(); zeros || err != nil {
		return zeros, err
	}
	start := d.bits.pos
	symbol, err := d.main.decode(&d.bits)
	if err != nil {
		return false, err
	}
	switch symbol {
	case 256:
		done, err := d.readEndOfBlock()
		if done || err != nil {
			return done, err
		}
		if err := d.readTables(); err != nil {
			return false, err
		}
		d.inBlock = true
		return false, nil
	case 257:
		// The record defines a program, which later members can use. Its filter
		// waits for bytes that this member does not have, and the next member
		// drops it.
		return false, d.readFilter(d.bits.ReadByte)
	}
	// It stays unread, for runToMarker.
	d.bits.pos = start
	return false, errPastSize
}

// restIsZero tells whether the rest of the packed data is zeros. It reads on
// only while the window holds nothing else. The zeros that a refill passed
// are then gone, but they are longer than any symbol, so what follows is wrong
// in both ways.
func (d *Decoder29) restIsZero() (bool, error) {
	b := &d.bits
	for {
		if b.pos < b.end {
			at := b.pos >> 3
			if b.data[at]<<(b.pos&7) != 0 {
				return false, nil
			}
			for _, c := range b.data[at+1 : b.end>>3] {
				if c != 0 {
					return false, nil
				}
			}
		}
		if b.refillAt == drained {
			return true, nil
		}
		b.pos = b.end
		if err := b.refill(); err != nil {
			return false, err
		}
	}
}

// readFilter reads the record of a filter, whose bytes read gives.
func (d *Decoder29) readFilter(read func() (byte, error)) error {
	flags, err := read()
	if err != nil {
		return err
	}
	n := int(flags&7) + 1
	if n >= 7 {
		c, err := read()
		if err != nil {
			return err
		}
		if n == 7 {
			n = int(c) + 7
		} else {
			low, err := read()
			if err != nil {
				return err
			}
			n = int(c)<<8 | int(low)
		}
	}
	record := d.spare[:0]
	for range n {
		c, err := read()
		if err != nil {
			return err
		}
		record = append(record, c)
	}
	d.spare = record
	d.vmBits.setBytes(record)
	return d.addFilter(flags)
}

// addFilter takes the record of a filter in vmBits.
func (d *Decoder29) addFilter(flags byte) error {
	b := &d.vmBits
	index := d.lastProgram
	if flags&0x80 != 0 {
		v, err := b.number()
		if err != nil {
			return err
		}
		if v == 0 {
			d.dropFilters()
			clear(d.programs)
			d.programs = d.programs[:0]
			index = 0
		} else {
			index = int(min(v-1, math.MaxInt32))
		}
	}
	if index > len(d.programs) {
		return errProgramIndex
	}
	d.lastProgram = index
	isNew := index == len(d.programs)

	start, err := b.number()
	if err != nil {
		return err
	}
	f := filter{program: index, start: d.hist.pos() + int64(start)}
	if flags&0x40 != 0 {
		f.start += 258
	}
	size := uint32(0)
	if !isNew {
		size = d.programs[index].blockSize
	}
	if flags&0x20 != 0 {
		if size, err = b.number(); err != nil {
			return err
		}
	}
	if size > vmMemorySize {
		return errFilterSize
	}
	f.n = int64(size)
	f.regs[3] = vmGlobalBase
	f.regs[4] = size
	if !isNew {
		// The count from before this record, as in rars.
		f.regs[5] = d.programs[index].count
	}
	if flags&0x10 != 0 {
		mask, err := b.bits(7)
		if err != nil {
			return err
		}
		for i := range f.regs {
			if mask>>i&1 != 0 {
				if f.regs[i], err = b.number(); err != nil {
					return err
				}
			}
		}
	}

	if isNew {
		if err := d.addProgram(size); err != nil {
			return err
		}
	} else {
		d.programs[index].count++
		d.programs[index].blockSize = size
	}

	if flags&8 != 0 {
		n, err := b.number()
		if err != nil {
			return err
		}
		if n > maxGlobal {
			return errGlobalSize
		}
		data, err := b.bytes(int(n))
		if err != nil {
			return err
		}
		f.globals = append(make([]byte, vmSystemSize, vmSystemSize+len(data)), data...)
	}
	if len(d.filters) >= maxFilters {
		return errFilters
	}
	d.filters = append(d.filters, f)
	return nil
}

// addProgram reads the code of a new program.
func (d *Decoder29) addProgram(blockSize uint32) error {
	if len(d.programs) >= maxPrograms {
		return errPrograms
	}
	n, err := d.vmBits.number()
	if err != nil {
		return err
	}
	if n == 0 {
		return errNoCode
	}
	if n >= maxVMCode {
		return errCodeSize
	}
	code, err := d.vmBits.bytes(int(n))
	if err != nil {
		return err
	}
	p := program{kind: identifyFilter(code), blockSize: blockSize}
	if p.kind == filterVM {
		if d.vm == nil {
			return ErrVMProgram
		}
		if p.code, err = parseProgram(code); err != nil {
			return err
		}
	}
	d.programs = append(d.programs, p)
	return nil
}

// safeEnd gives how much of the output up to end no filter waits for.
func (d *Decoder29) safeEnd(end int64) (int64, error) {
	pos := d.hist.pos()
	for i := range d.filters {
		f := &d.filters[i]
		if f.start >= end || f.end() <= d.flushed {
			continue
		}
		if f.end() > d.target {
			return 0, errFilterRange
		}
		if f.end() > pos {
			end = min(end, f.start)
		}
	}
	return end, nil
}

// output gives the bytes between two positions, and undoes the filters that lie
// within them. They hold until the next call of decode.
func (d *Decoder29) output(start, end int64) ([]byte, error) {
	inside := func(f *filter) bool { return f.start >= start && f.end() <= end }
	out, pos := d.filtered[:0], start
	filtered := false
	for i := 0; i < len(d.filters); {
		f := &d.filters[i]
		if !inside(f) {
			i++
			continue
		}
		if f.start < pos {
			return nil, errFilterOverlap
		}
		filtered = true
		from, to := f.start, f.end()
		out = append(out, d.hist.raw(pos, from)...)
		d.block = append(d.block[:0], d.hist.raw(from, to)...)
		// The filters after this one can change the same bytes again. A program
		// of its own earns its budget from them once.
		first, covered := true, to-from
		for ; i < len(d.filters); i++ {
			f := &d.filters[i]
			if !inside(f) {
				continue
			}
			if !first && (f.start != from || f.n != int64(len(d.block))) {
				break
			}
			first = false
			if d.programs[f.program].kind != filterVM {
				if err := d.applyStandard(f, uint32(from-d.start)); err != nil {
					return nil, err
				}
				continue
			}
			if err := d.applyProgram(f, uint32(from-d.start), covered); err != nil {
				return nil, err
			}
			covered = 0
		}
		out = append(out, d.block...)
		pos = to
	}
	if !filtered {
		return d.hist.raw(start, end), nil
	}
	out = append(out, d.hist.raw(pos, end)...)
	d.filtered = out
	d.keepFilters(func(f *filter) bool { return !inside(f) })
	return out, nil
}

// applyProgram runs a program that is not a standard one on the block. covered
// is the number of bytes that it earns budget from.
func (d *Decoder29) applyProgram(f *filter, offset uint32, covered int64) error {
	p := &d.programs[f.program]
	limit := d.vm.take(&d.work, covered)
	if limit == 0 {
		return errVMWork
	}
	if d.machine == nil {
		d.machine = new(machine)
	}
	globals := f.globals
	if len(globals) == 0 {
		globals = p.globals
	}
	used, err := d.machine.run(p.code, d.block, f.regs, globals, offset, p.count, limit)
	d.vm.spend(&d.work, limit, used)
	if err != nil {
		if errors.Is(err, errVMLimit) && limit < vmMaxInstructions {
			err = errVMWork
		}
		return err
	}
	d.block = append(d.block[:0], d.machine.output()...)
	p.globals = append(p.globals[:0], d.machine.globals()...)
	return nil
}
