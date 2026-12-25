// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/codec/rar50.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package codec

import (
	"io"
	"math"
	"slices"
)

// The sizes of the Huffman tables of RAR 5 and RAR 7.
const (
	levelSize50  = 20
	mainSize50   = 306
	distSize50   = 64
	distSize70   = 80
	alignSize50  = 16
	lengthSize50 = 44
)

// UnknownSize is the size of a member that does not declare it. The member
// then ends with its stream.
const UnknownSize = math.MaxInt64

// BufferedSize is the size of the largest member whose filters can come in
// any order, as in rars.
const BufferedSize = 16 << 20

// readStep is the most that a block takes in memory before its bytes arrive.
const readStep = 1 << 20

// Params50 describes the compressed data of one member.
type Params50 struct {
	Size  int64 // The size that the member declares, or UnknownSize.
	Dict  int64 // The size of the dictionary.
	V7    bool  // The algorithm of RAR 7, with distances over 4 GiB.
	Solid bool  // The member goes on with the window of the one before.
}

// Decoder50 decodes the members of a RAR 5 or RAR 7 archive. The members of a
// solid archive share one decoder, and each must be read to its end before
// the next one starts.
type Decoder50 struct {
	src    io.Reader
	win    window
	stage  stage
	tables *tables50
	spare  tables50
	reps   [4]int64
	length int // The length of the last match.

	block   []byte // The payload of the block, and bitPad zeros.
	bits    bitReader
	bitEnd  int // Where the symbols of the block end, in bits.
	last    bool
	inBlock bool

	size      int64
	v7        bool
	written   int64 // The bytes of the member that were decoded.
	overrun   int64 // The bytes that the last match wrote past the member.
	pending   int   // The newest bytes of the window that stage did not get.
	failed    error // A fault that the rest of the stream decodes past.
	early     bool
	done      bool
	err       error
	readySent int
}

// tables50 holds the four codes of a block.
type tables50 struct {
	main, dist, align, length huffman
	// aligned tells whether the low bits of a distance have a code.
	aligned bool
}

var (
	errDictionary   = corrupt("the dictionary size is not supported")
	errBlockSize    = corrupt("the length of a block size is invalid")
	errBlockSum     = corrupt("the checksum of a block header does not match")
	errRepeatLength = corrupt("a table repeats a length before the first one")
	errNoTables     = corrupt("a block uses the tables of a block that is missing")
	errNoRepeat     = corrupt("a match repeats a distance that is not set")
	errFilterRange  = corrupt("a filter reaches past the end of the member")
	errFilterKind   = corrupt("the kind of a filter is not supported")
	errPastEnd      = corrupt("the stream goes on past the size of the member")
)

// Reset starts a member, whose packed data is src.
func (d *Decoder50) Reset(src io.Reader, p Params50) error {
	d.src, d.size, d.v7 = src, p.Size, p.V7
	d.written, d.overrun, d.pending = 0, 0, 0
	d.inBlock, d.last, d.early, d.done = false, false, false, false
	d.failed, d.err, d.readySent = nil, nil, 0
	d.stage.reset(p.Size > BufferedSize)
	if p.Dict <= 0 || p.Dict > math.MaxInt-windowSlack {
		d.err = errDictionary
		return d.err
	}
	if !p.Solid {
		d.tables = nil
		d.reps = [4]int64{}
		d.length = 0
		d.win.reset()
	}
	d.win.setDict(int(p.Dict))
	return nil
}

// EndedEarly tells whether the stream of the member ended before its declared
// size. Only a checksum can then tell whether the member is whole.
func (d *Decoder50) EndedEarly() bool {
	return d.early
}

// History gives a copy of the newest n bytes that the next member of a solid
// archive can reach, or all of them if they are fewer.
func (d *Decoder50) History(n int) []byte {
	a, b := d.win.last(min(n, d.win.n))
	return append(append(make([]byte, 0, len(a)+len(b)), a...), b...)
}

// Written gives the number of bytes that the member decoded to.
func (d *Decoder50) Written() int64 {
	return d.written
}

// Read gives the bytes of the member. It ends with io.EOF.
func (d *Decoder50) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		for d.readySent < len(d.stage.ready) {
			chunk := d.stage.ready[d.readySent]
			n := copy(p, chunk)
			if n == len(chunk) {
				d.readySent++
			} else {
				d.stage.ready[d.readySent] = chunk[n:]
			}
			if n > 0 {
				return n, nil
			}
		}
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		d.stage.recycle()
		d.readySent = 0
		if err := d.fill(); err != nil {
			// A solid member after this one starts from the window before it.
			d.win.forget(d.written + d.overrun)
			d.stage.recycle()
			d.err = err
			if d.failed != nil {
				d.err = d.failed
			}
		}
	}
}

// flush hands the bytes that were decoded to the stage.
func (d *Decoder50) flush() {
	if d.failed == nil && d.pending > 0 {
		a, b := d.win.last(d.pending)
		d.stage.write(a)
		d.stage.write(b)
	}
	d.pending = 0
	d.stage.release()
}

// fail ends the member with a fault that the stream can be decoded past. The
// rest feeds the window of the next solid member.
func (d *Decoder50) fail(err error) {
	if d.failed == nil {
		d.flush()
		d.failed = err
	}
}

// fill decodes until there are bytes to hand on, or the member ends.
func (d *Decoder50) fill() error {
	for d.pending < flushSize && d.written < d.size {
		if !d.inBlock {
			if d.last {
				return d.finish()
			}
			if err := d.nextBlock(); err != nil {
				return err
			}
		}
		if err := d.decodeBlock(); err != nil {
			return err
		}
	}
	if d.written >= d.size {
		if err := d.checkEnd(); err != nil {
			return err
		}
		return d.finish()
	}
	d.flush()
	return nil
}

// finish ends a member whose stream decoded to its end.
func (d *Decoder50) finish() error {
	d.flush()
	d.done = true
	if d.failed != nil {
		// The window keeps the bytes of the member, so this is not an error
		// of fill, which would take them back.
		d.err = d.failed
		return nil //nolint:nilerr // Read gives the error
	}
	if d.written < d.size {
		if len(d.stage.filters) > 0 {
			return ErrTruncated
		}
		d.early = true
	}
	return nil
}

// readBlock reads the header and the payload of the next block. It tells
// whether the block has tables.
func (d *Decoder50) readBlock() (bool, error) {
	var head [5]byte
	if _, err := io.ReadFull(d.src, head[:2]); err != nil {
		return false, truncated(err)
	}
	flags := head[0]
	sizeLen := int(flags>>3&3) + 1
	if sizeLen == 4 {
		return false, errBlockSize
	}
	if _, err := io.ReadFull(d.src, head[2:2+sizeLen]); err != nil {
		return false, truncated(err)
	}
	if head[0]^head[1]^head[2]^head[3]^head[4] != 0x5a {
		return false, errBlockSum
	}
	size := int(head[2]) | int(head[3])<<8 | int(head[4])<<16
	d.block = d.block[:0]
	for len(d.block) < size {
		at := len(d.block)
		n := min(size-at, readStep)
		d.block = slices.Grow(d.block, n+bitPad)[:at+n]
		if _, err := io.ReadFull(d.src, d.block[at:]); err != nil {
			return false, truncated(err)
		}
	}
	d.block = append(d.block, make([]byte, bitPad)...)
	d.bits = newBitReader(d.block, size)
	d.bitEnd = 0
	if size > 0 {
		d.bitEnd = (size-1)*8 + int(flags&7) + 1
	}
	d.last = flags&0x40 != 0
	return flags&0x80 != 0, nil
}

// nextBlock starts the next block.
func (d *Decoder50) nextBlock() error {
	tables, err := d.readBlock()
	if err != nil {
		return err
	}
	if tables {
		if err := d.readTables(); err != nil {
			return err
		}
	}
	if d.tables == nil {
		return errNoTables
	}
	d.inBlock = true
	return nil
}

// readTables reads the codes at the start of a block.
func (d *Decoder50) readTables() error {
	var levels [levelSize50]byte
	for i := 0; i < len(levels); {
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
				i += int(zeros) + 2
				continue
			}
		}
		levels[i] = byte(v)
		i++
	}
	// The spare tables serve as the code of the lengths. set replaces them.
	level := &d.spare.main
	counts, err := countLengths(levels[:])
	if err != nil {
		return err
	}
	level.set(levels[:], counts)

	distSize := distSize50
	if d.v7 {
		distSize = distSize70
	}
	var all [mainSize50 + distSize70 + alignSize50 + lengthSize50]byte
	lengths := all[:mainSize50+distSize+alignSize50+lengthSize50]
	for i := 0; i < len(lengths); {
		symbol, err := level.decode(&d.bits)
		if err != nil {
			return err
		}
		if symbol < 16 {
			lengths[i] = byte(symbol)
			i++
			continue
		}
		var value byte
		if symbol < 18 {
			if i == 0 {
				return errRepeatLength
			}
			value = lengths[i-1]
		}
		extra, base := 3, 3
		if symbol&1 == 1 {
			extra, base = 7, 11
		}
		n, err := d.bits.bits(extra)
		if err != nil {
			return err
		}
		for end := min(i+int(n)+base, len(lengths)); i < end; i++ {
			lengths[i] = value
		}
	}
	return d.setTables(lengths, distSize)
}

// setTables makes the codes of a block. It changes none of them if the
// lengths of one are invalid.
func (d *Decoder50) setTables(lengths []byte, distSize int) error {
	parts := [4][]byte{}
	var counts [4][16]uint16
	for i, n := range [4]int{mainSize50, distSize, alignSize50, lengthSize50} {
		parts[i], lengths = lengths[:n], lengths[n:]
		var err error
		if counts[i], err = countLengths(parts[i]); err != nil {
			return err
		}
	}
	t := &d.spare
	t.main.set(parts[0], counts[0])
	t.dist.set(parts[1], counts[1])
	t.align.set(parts[2], counts[2])
	t.length.set(parts[3], counts[3])
	t.aligned = false
	for _, n := range parts[2] {
		if n != 0 && n != 4 {
			t.aligned = true
		}
	}
	if d.tables == nil {
		d.tables = new(tables50)
	}
	*d.tables, d.spare = d.spare, *d.tables
	return nil
}

// decodeBlock decodes symbols until the block ends, the member ends or there
// are enough bytes to hand on.
func (d *Decoder50) decodeBlock() error {
	t := d.tables
	b := &d.bits
	for b.pos < d.bitEnd {
		if d.pending >= flushSize || d.written >= d.size {
			return nil
		}
		// The room of the longest match.
		d.win.room(windowSlack - flushSize)
		symbol, err := t.main.decode(b)
		if err != nil {
			return err
		}
		if symbol < 256 {
			d.win.put(byte(symbol))
			d.pending++
			d.written++
			continue
		}
		switch {
		case symbol >= 262:
			n, err := matchLength(b, symbol-262)
			if err != nil {
				return err
			}
			dist, err := d.distance()
			if err != nil {
				return err
			}
			if dist > 0x100 {
				n++
				if dist > 0x2000 {
					n++
					if dist > 0x40000 {
						n++
					}
				}
			}
			d.reps = [4]int64{dist, d.reps[0], d.reps[1], d.reps[2]}
			d.length = n
		case symbol == 256:
			if err := d.readFilter(); err != nil {
				return err
			}
			continue
		case symbol == 257:
			if d.length == 0 {
				continue
			}
		default:
			i := symbol - 258
			dist := d.reps[i]
			if dist == 0 {
				d.fail(errNoRepeat)
			}
			slot, err := t.length.decode(b)
			if err != nil {
				return err
			}
			n, err := matchLength(b, slot)
			if err != nil {
				return err
			}
			copy(d.reps[1:i+1], d.reps[:i])
			d.reps[0] = dist
			d.length = n
		}
		d.match()
	}
	d.inBlock = false
	return nil
}

// match writes the last match. The bytes past the end of the member go only
// to the window, for the next solid member.
func (d *Decoder50) match() {
	n := int(min(int64(d.length), d.size-d.written))
	d.win.copyMatch(d.reps[0], d.length)
	d.pending += n
	d.written += int64(n)
	if past := d.length - n; past > 0 {
		// The member ends here, so its bytes are taken from the window now.
		d.overrun = int64(past)
		if d.failed == nil {
			a, b := d.win.last(min(d.pending+past, d.win.n))
			k := len(a) + len(b) - past
			d.stage.write(a[:min(k, len(a))])
			d.stage.write(b[:max(k-len(a), 0)])
		}
		d.pending = 0
	}
}

// matchLength reads the length of a match whose slot is known.
func matchLength(b *bitReader, slot int) (int, error) {
	if slot < 8 {
		return slot + 2, nil
	}
	n := slot>>2 - 1
	extra, err := b.bits(n)
	return (4|slot&3)<<n + int(extra) + 2, err
}

// distance reads the distance of a match.
func (d *Decoder50) distance() (int64, error) {
	slot, err := d.tables.dist.decode(&d.bits)
	if err != nil {
		return 0, err
	}
	if slot < 4 {
		return int64(slot) + 1, nil
	}
	n := (slot - 2) >> 1
	base := int64(2|slot&1)<<n + 1
	if n < 4 || !d.tables.aligned {
		extra, err := d.bits.bits(n)
		return base + int64(extra), err
	}
	high, err := d.bits.bits(n - 4)
	if err != nil {
		return 0, err
	}
	low, err := d.tables.align.decode(&d.bits)
	return base + int64(high)<<4 + int64(low), err
}

// filterRecord is a filter as the stream holds it, before its kind is known
// to be good.
type filterRecord struct {
	offset, n int64
	kind      int
	channels  int
}

// readFilterRecord reads the record of a filter.
func readFilterRecord(b *bitReader) (filterRecord, error) {
	var r filterRecord
	for _, field := range []*int64{&r.offset, &r.n} {
		count, err := b.bits(2)
		if err != nil {
			return r, err
		}
		for i := range int(count) + 1 {
			v, err := b.bits(8)
			if err != nil {
				return r, err
			}
			*field |= int64(v) << (8 * i)
		}
	}
	kind, err := b.bits(3)
	if err != nil {
		return r, err
	}
	r.kind = int(kind)
	if r.kind == filterDelta {
		channels, err := b.bits(5)
		if err != nil {
			return r, err
		}
		r.channels = int(channels) + 1
	}
	return r, nil
}

// readFilter reads a filter, and gives it to the stage.
func (d *Decoder50) readFilter() error {
	r, err := readFilterRecord(&d.bits)
	if err != nil || d.failed != nil {
		return err
	}
	f := filter{start: d.written + r.offset, n: r.n, kind: r.kind, channels: r.channels}
	switch {
	case r.kind > filterARM:
		d.fail(errFilterKind)
	case f.start+f.n > d.size:
		d.fail(errFilterRange)
	default:
		// The stage must have the bytes before the filter, because its queue
		// changes how they pass.
		d.flush()
		return d.stage.add(f)
	}
	return nil
}

// checkEnd reads the stream from the end of the member to the end of the last
// block. It can hold filter records and zero bits, and the tables of a block
// serve the next solid member. Data that is not a block ends the stream.
func (d *Decoder50) checkEnd() error {
	if d.written == 0 && !d.inBlock {
		// An empty member still has a block of its own.
		if err := d.nextBlock(); err != nil {
			return err
		}
	}
	for {
		if err := d.checkRest(); err != nil {
			return err
		}
		if d.last {
			return nil
		}
		tables, err := d.readBlock()
		if err != nil {
			if isCorrupt(err) {
				return nil
			}
			return err
		}
		if tables {
			if err := d.readTables(); err != nil {
				return err
			}
		}
		if d.tables == nil {
			return errNoTables
		}
	}
}

// checkRest refuses a block that goes on with more than filter records and
// zero bits.
func (d *Decoder50) checkRest() error {
	b := d.bits
	for {
		record := b
		if symbol, err := d.tables.main.decode(&record); err != nil || symbol != 256 {
			break
		}
		if _, err := readFilterRecord(&record); err != nil || record.pos > d.bitEnd {
			break
		}
		b = record
	}
	for b.pos < d.bitEnd {
		v, err := b.bits(min(d.bitEnd-b.pos, 32))
		if err != nil {
			return err
		}
		if v != 0 {
			return errPastEnd
		}
	}
	return nil
}
