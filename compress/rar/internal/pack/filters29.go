// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the filters of src/codec/rar29/encoder.rs of the crate
// rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: a range counts from the start of the member in 64 bits.

package pack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/xo/magic/compress/rar/internal/match"
)

// ErrFilter reports a filter that the format or the member cannot have.
var ErrFilter = errors.New("the filter is not valid")

// FilterKind is a kind of filter of RAR 2.9 to 4.x.
type FilterKind uint8

// The filters. The channels of a delta or an audio filter, and the width of
// an RGB filter in bytes, come with them.
const (
	FilterDelta FilterKind = iota
	FilterE8
	FilterE8E9
	FilterItanium
	FilterRGB
	FilterAudio
)

// Filter is a filter and its parameters.
type Filter struct {
	Kind FilterKind
	// Channels is for FilterDelta and FilterAudio.
	Channels int
	// Width is the bytes of a row, and PosR the place of red in a pixel, for
	// FilterRGB.
	Width, PosR int
}

const (
	maxFilterBlock      = 128 << 10
	maxDeltaFilterBlock = 120_000
	maxDeltaChannels    = 32
	maxAudioChannels    = 128
	// maxQueuedFilters is how many filters a reader queues.
	maxQueuedFilters = 8193
	x86FileSize      = 0x0100_0000
)

// filterRange is a filter on the bytes of a member from start to end.
type filterRange struct {
	filter     Filter
	start, end int64
}

// record29 is a filter that was applied, as the reader must undo it.
type record29 struct {
	start, size int64
	regs        [2]uint32
	// nregs is how many of regs the record sets.
	nregs int
	code  string
}

// chunking gives the unit of a filter and the most bytes that one record
// covers.
func (f Filter) chunking() (unit, chunk int64, err error) {
	switch f.Kind {
	case FilterDelta:
		if f.Channels <= 0 || f.Channels > maxDeltaFilterBlock {
			return 0, 0, fmt.Errorf("%w: the channel count is out of range", ErrFilter)
		}
		return int64(f.Channels), int64(maxDeltaFilterBlock - maxDeltaFilterBlock%f.Channels), nil
	case FilterAudio:
		if f.Channels <= 0 || f.Channels > maxAudioChannels {
			return 0, 0, fmt.Errorf("%w: the channel count is out of range", ErrFilter)
		}
		return int64(f.Channels), int64(maxDeltaFilterBlock - maxDeltaFilterBlock%f.Channels), nil
	case FilterRGB:
		if f.Width <= 0 || f.Width > maxFilterBlock {
			return 0, 0, fmt.Errorf("%w: the width is out of range", ErrFilter)
		}
		return int64(max(f.Width, 3)), int64(maxFilterBlock - maxFilterBlock%f.Width), nil
	case FilterE8, FilterE8E9, FilterItanium:
		return 4, maxFilterBlock, nil
	}
	return 0, 0, fmt.Errorf("%w: unknown kind %d", ErrFilter, f.Kind)
}

// pieces29 cuts the range of a filter in the pieces of its records.
type pieces29 struct {
	filter      Filter
	next, end   int64
	chunk, unit int64
}

func newPieces29(r filterRange) (pieces29, error) {
	if r.start >= r.end {
		return pieces29{}, fmt.Errorf("%w: the range is empty", ErrFilter)
	}
	unit, chunk, err := r.filter.chunking()
	if r.end-r.start <= chunk {
		unit = 0
	}
	return pieces29{filter: r.filter, next: r.start, end: r.end, chunk: chunk, unit: unit}, err
}

// peek gives the next piece. A tail that is shorter than a unit has no filter.
func (p *pieces29) peek() (filterRange, bool) {
	end := min(p.next+p.chunk, p.end)
	if p.next >= p.end || end-p.next < p.unit {
		return filterRange{}, false
	}
	return filterRange{p.filter, p.next, end}, true
}

// splitFilter appends the pieces of a filter to out.
func splitFilter(out []filterRange, r filterRange) ([]filterRange, error) {
	p, err := newPieces29(r)
	if err != nil {
		return nil, err
	}
	for piece, ok := p.peek(); ok; piece, ok = p.peek() {
		out = append(out, piece)
		p.next = piece.end
	}
	return out, nil
}

// offsetsInvert tells whether the reader can undo an x86 filter on a range. It
// counts positions in 32 bits, and takes them as signed.
func (r filterRange) offsetsInvert() bool {
	if r.filter.Kind != FilterE8 && r.filter.Kind != FilterE8E9 || r.end-r.start <= 4 {
		return true
	}
	last := r.end - 5
	return r.start>>32 == last>>32 && last&0xffff_ffff < 1<<31
}

// applyFilters filters the bytes of a member from offset on, and gives the
// records in the order of their ranges. The filters of one range are undone in
// their order, so they are applied in the other one.
func applyFilters(data []byte, offset int64, filters []filterRange) ([]record29, error) {
	ordered := slices.Clone(filters)
	slices.SortStableFunc(ordered, func(a, b filterRange) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return 0
	})
	records := make([]record29, 0, len(filters))
	previous := int64(0)
	for len(ordered) != 0 {
		first := ordered[0]
		if first.start < previous {
			return nil, fmt.Errorf("%w: ranges overlap in part", ErrFilter)
		}
		n := 1
		for n < len(ordered) && ordered[n].start == first.start && ordered[n].end == first.end {
			n++
		}
		from := len(records)
		for i := n - 1; i >= 0; i-- {
			if !ordered[i].offsetsInvert() {
				continue
			}
			r, err := applyFilter(data, offset, ordered[i])
			if err != nil {
				return nil, err
			}
			records = append(records, r)
		}
		slices.Reverse(records[from:])
		previous = first.end
		ordered = ordered[n:]
	}
	return records, nil
}

func applyFilter(data []byte, offset int64, r filterRange) (record29, error) {
	if r.start < offset || r.end > offset+int64(len(data)) || r.start >= r.end {
		return record29{}, fmt.Errorf("%w: the range is outside of the data", ErrFilter)
	}
	b := data[r.start-offset : r.end-offset]
	rec := record29{start: r.start, size: r.end - r.start}
	f := r.filter
	switch f.Kind {
	case FilterE8:
		encodeX86(b, uint32(r.start), 0xff)
		rec.code = codeE8
	case FilterE8E9:
		encodeX86(b, uint32(r.start), 0xfe)
		rec.code = codeE8E9
	case FilterDelta:
		if f.Channels > maxDeltaChannels {
			return rec, fmt.Errorf("%w: the channel count is out of range", ErrFilter)
		}
		copy(b, encodeDelta(b, f.Channels))
		rec.regs[0], rec.nregs = uint32(f.Channels), 1
		rec.code = codeDelta
	case FilterItanium:
		encodeItanium(b, uint32(r.start))
		rec.code = codeItanium
	case FilterRGB:
		if len(b) < 3 || f.Width == 0 || f.Width%3 != 0 || f.Width > len(b) || f.PosR > 2 {
			return rec, fmt.Errorf("%w: the parameters of the RGB filter do not fit", ErrFilter)
		}
		copy(b, encodeRGB(b, f.Width, f.PosR))
		rec.regs[0], rec.nregs = uint32(f.Width)+3, 1
		if f.PosR != 0 {
			rec.regs[1], rec.nregs = uint32(f.PosR), 2
		}
		rec.code = codeRGB
	case FilterAudio:
		copy(b, encodeAudio(b, f.Channels))
		rec.regs[0], rec.nregs = uint32(f.Channels), 1
		rec.code = codeAudio
	}
	return rec, nil
}

// encodeX86 makes the targets of calls absolute. The opcodes are the bytes
// that are 0xe8 under mask.
func encodeX86(data []byte, offset uint32, mask byte) {
	for i := 0; i+4 < len(data); i++ {
		if data[i]&mask != 0xe8 {
			continue
		}
		at := offset + uint32(i) + 1
		arg := data[i+1 : i+5]
		addr := binary.LittleEndian.Uint32(arg)
		if v := addr + at; v < x86FileSize {
			binary.LittleEndian.PutUint32(arg, v)
		} else if v := addr - x86FileSize; v&0x8000_0000 != 0 && (v+at)&0x8000_0000 == 0 {
			binary.LittleEndian.PutUint32(arg, v)
		}
		i += 4
	}
}

// encodeDelta gives the differences of each channel, one channel after the
// other.
func encodeDelta(data []byte, channels int) []byte {
	out := make([]byte, 0, len(data))
	for c := range channels {
		prev := byte(0)
		for i := c; i < len(data); i += channels {
			out = append(out, prev-data[i])
			prev = data[i]
		}
	}
	return out
}

func encodeItanium(data []byte, offset uint32) {
	offset >>= 4
	for ; len(data) > 21; data = data[16:] {
		mask := 0x334b_0000 >> (data[0] & 0x1e) & 3
		if mask != 0 {
			for mask++; mask <= 4; mask++ {
				p := data[mask*5-8:]
				if p[3]>>mask&15 != 5 {
					continue
				}
				raw := binary.LittleEndian.Uint32(p)
				v := (raw>>mask + offset) & 0xf_ffff
				binary.LittleEndian.PutUint32(p, raw&^(0xf_ffff<<mask)|v<<mask)
			}
		}
		offset++
	}
}

func encodeRGB(data []byte, width, posR int) []byte {
	work := slices.Clone(data)
	for i := posR; i < len(work)-2; i += 3 {
		work[i] -= work[i+1]
		work[i+2] -= work[i+1]
	}
	out := make([]byte, 0, len(data))
	for c := range 3 {
		prev := byte(0)
		for i := c; i < len(work); i += 3 {
			predicted := prev
			if i >= width+3 {
				predicted = predictRGB(prev, work[i-width], work[i-width-3])
			}
			out = append(out, predicted-work[i])
			prev = work[i]
		}
	}
	return out
}

// predictRGB gives the neighbor that is the nearest to a plane through the
// three.
func predictRGB(prev, upper, corner byte) byte {
	pa := abs(int(upper) - int(corner))
	pb := abs(int(prev) - int(corner))
	pc := abs(int(prev) + int(upper) - 2*int(corner))
	switch {
	case pa <= pb && pa <= pc:
		return prev
	case pb <= pc:
		return upper
	}
	return corner
}

func abs[T int | int32](v T) T {
	if v < 0 {
		return -v
	}
	return v
}

func encodeAudio(data []byte, channels int) []byte {
	out := make([]byte, 0, len(data))
	for c := range channels {
		var last byte
		var delta, d1, d2, k1, k2, k3 int32
		var dif [7]uint32
		for i, n := c, 0; i < len(data); i, n = i+channels, n+1 {
			d3 := d2
			d2 = delta - d1
			d1 = delta
			b := data[i]
			coded := byte((8*int32(last)+k1*d1+k2*d2+k3*d3)>>3) - b
			out = append(out, coded)
			delta = int32(int8(b - last))
			last = b
			d := int32(int8(coded)) << 3
			dif[0] += uint32(abs(d))
			dif[1] += uint32(abs(d - d1))
			dif[2] += uint32(abs(d + d1))
			dif[3] += uint32(abs(d - d2))
			dif[4] += uint32(abs(d + d2))
			dif[5] += uint32(abs(d - d3))
			dif[6] += uint32(abs(d + d3))
			if n&0x1f != 0 {
				continue
			}
			best := 0
			for j, v := range dif {
				if v < dif[best] {
					best = j
				}
			}
			dif = [7]uint32{}
			k := &k1
			switch best {
			case 0:
				continue
			case 3, 4:
				k = &k2
			case 5, 6:
				k = &k3
			}
			if best%2 == 1 {
				if *k >= -16 {
					*k--
				}
			} else if *k < 16 {
				*k++
			}
		}
	}
	return out
}

// declared29 is what a reader knows of the filters of a member so far.
type declared29 struct {
	programs []string
	queued   []int64
}

// encode gives the record of a filter as a reader wants it at the position
// base. The code of a program goes only in its first record.
func (d *declared29) encode(r *record29, base, window int64) ([]byte, error) {
	for len(d.queued) != 0 && d.queued[0]+maxHistory29 <= base {
		d.queued = d.queued[1:]
	}
	if len(d.queued) >= maxQueuedFilters {
		return nil, fmt.Errorf("%w: a reader cannot queue so many", ErrFilter)
	}
	d.queued = append(d.queued, r.start+r.size)

	selector := slices.Index(d.programs, r.code) + 1
	include := selector == 0
	if include {
		d.programs = append(d.programs, r.code)
		if len(d.programs) > 1 {
			selector = len(d.programs)
		}
	}
	start := r.start - base
	if start < 0 || start >= window {
		return nil, fmt.Errorf("%w: it starts too far from its block", ErrFilter)
	}

	var body match.BitWriter
	writeNumber29(&body, uint32(selector))
	writeNumber29(&body, uint32(start))
	writeNumber29(&body, uint32(r.size))
	if r.nregs != 0 {
		body.Write(1<<r.nregs-1, 7)
		for _, v := range r.regs[:r.nregs] {
			writeNumber29(&body, v)
		}
	}
	if include {
		writeNumber29(&body, uint32(len(r.code)))
		for i := range len(r.code) {
			body.Write(uint64(r.code[i]), 8)
		}
	}
	b := body.Finish()

	first := byte(0x80 | 0x20)
	if r.nregs != 0 {
		first |= 0x10
	}
	var out []byte
	switch n := len(b); {
	case n <= 6:
		out = append(out, first|byte(n-1))
	case n <= 262:
		out = append(out, first|6, byte(n-7))
	default:
		out = append(out, first|7, byte(n>>8), byte(n))
	}
	return append(out, b...), nil
}

// writeNumber29 writes a number as the RARVM reads it.
func writeNumber29(w *match.BitWriter, v uint32) {
	switch {
	case v < 16:
		w.Write(uint64(v), 6)
	case v < 256:
		w.Write(1<<8|uint64(v), 10)
	case v <= 0xffff:
		w.Write(2<<16|uint64(v), 18)
	default:
		w.Write(3<<32|uint64(v), 34)
	}
}

// The programs of the filters, as every archiver writes them. A reader knows
// them by their checksums.
const (
	codeE8 = "\x97\x1b\x01\x28\x07\x06\x98\x08\x00\x00\x00\xd1\x3a\x10\x15\x92\xec\x50\xcb\x99" +
		"\x20\xb9\x25\xf0\x29\x19\x15\x53\x03\x12\xae\x51\x10\x35\x59\x2b\x60\x04\x15\x6d" +
		"\x40\x66\xab\x02\x34\x49\x04\x36\x02\x52\x3e\x97\x00"
	codeE8E9 = "\x84\x1b\x01\x28\x11\x10\x69\x80\x80\x00\x00\x0d\x13\xa1\x01\xc6\x89\xd2\x80\xac" +
		"\x97\x62\x85\x5c\xc9\x05\xc9\x2f\x81\x48\xc8\xaa\x98\x18\x95\x72\x88\x81\xaa\xc9" +
		"\x5b\x00\x20\xab\x6a\x03\x35\x58\x11\xa2\x48\x21\xb0\x12\x91\xf4\xb8"
	codeDelta = "\x2f\x01\x9a\x41\x80\xec\x27\x48\x2f\x09\x76\x6d\xd3\xea\x41\x5b\x59\x44\xe8\x17" +
		"\x5c\xe1\x6c\x91\x4c\x4e\x3f\x77\x00"
	codeItanium = "\x46\x9e\x08\x08\x0c\x0c\x00\x00\x0e\x0e\x08\x08\x00\x00\x08\x08\x00\x00\x6c\x11" +
		"\x5a\x04\xac\x0c\xc4\xcc\x5c\x08\x18\x46\x24\x08\xf9\xa0\x44\x25\x12\x12\x45\x85" +
		"\x99\x0c\x14\x00\x26\x25\x58\x99\x90\x03\x38\x1a\x08\xdc\x02\x30\x0c\x4e\xd1\x1d" +
		"\x89\xa1\xe2\xd0\x55\x11\x33\x60\x8c\x5a\x23\x06\xde\x06\x18\x00\x7f\xff\xfc\x4d" +
		"\xcc\x19\x17\xb3\x06\xc4\x44\xb2\x32\x5a\x44\xc4\xa6\x01\xf4\x24\x88\x83\x38\xcc" +
		"\xc4\x11\x09\x87\xa6\xe0\x46\x02\xb2\x24\x03\xe2\xa0\x32\x54\x83\x52\xc5\xb1\x70"
	codeRGB = "\xc5\x01\x9a\x41\x95\xc9\xa6\x4d\xba\x4b\x14\x0a\xf4\x9b\x80\x4c\x00\x15\xa6\xa8" +
		"\x07\x26\x2a\xc9\xc4\x8b\x86\x62\x32\x0f\x86\x64\x24\x06\x66\x71\x19\x98\xcc\x43" +
		"\x33\x31\x99\x00\x66\x88\x33\x30\xcc\xd1\x0e\x98\x0b\x33\x34\x40\x0c\xd1\x46\x66" +
		"\x19\x9a\x28\xcc\x49\x80\xb3\x33\x45\x00\xcd\x18\x66\x61\x99\xa3\x0c\xc8\x98\x0b" +
		"\x33\x34\x60\x4c\xd1\x06\x68\xa5\x20\x62\x66\x88\x33\x46\x28\x05\x0f\x32\x0c\x4c" +
		"\xd1\x46\x68\xc5\x00\x41\xe4\x8f\xc8\x85\x5e\x02\x7c\xc9\x26\x81\x83\xb0\x9d\xc2" +
		"\xde\x9c\x78\xac\xd6\x68\xb4\x0e\x71\xdb\xb2\x49\x38\x6e\x02\x2a\x2c\x41\x2b\x10" +
		"\x98\x82\x49\x03\x14\xf4\xe1\x97\x00"
	codeAudio = "\x47\x01\x9a\x41\x95\xe5\x72\x0d\xc2\x64\x82\x74\x93\x24\xb1\x40\x06\xd8\x38\x44" +
		"\x00\xa8\x01\x34\x11\xdc\xa1\xba\x01\x99\x0c\xc4\x03\x31\x19\xa4\x06\x66\x22\x60" +
		"\x4d\x9a\x40\x0d\x66\x8e\x60\xd0\x30\x40\x18\x26\xc1\xc8\xf6\xe6\x26\x13\x78\x92" +
		"\x08\xe8\x50\xbc\x5a\x07\xc6\xe9\xf5\x20\xa9\xa0\xed\x37\x33\x47\x39\x66\x90\x70" +
		"\x19\xa3\x9b\xcf\x25\x83\x80\xc1\xbd\x30\x16\x6e\x23\x34\x93\x81\x16\x09\xb0\x50" +
		"\x18\x3b\x4d\xc8\x4c\x05\x9b\x88\xc5\x28\xe0\x76\x93\x90\x98\x0b\x37\x11\x8a\x59" +
		"\xc4\x80\x42\x48\x43\xa9\x47\xee\x43\x34\x60\x47\xd4\x4a\x0d\xbb\xd3\x59\xa4\x86" +
		"\xee\x05\x09\x40\x26\xc9\x34\x24\x76\xa0\x30\x6a\x20\xea\x02\x20\x04\xa0\x41\x50" +
		"\x9e\x50\x3f\xe6\xe1\x28\x94\x46\x01\xbd\x8b\x40\xf0\x68\x11\x36\xc9\xa1\x92\x38" +
		"\x11\x41\x9c\xa8\x95\x10\xee\x50\x66\x2b\x00\x20\x95\x11\x04\x02\x62\xac\x66\x8c" +
		"\x6a\xca\x26\x40\xb2\x67\x1b\x4b\x26\xcc\x64\x8a\x62\x71\xa2\xb8"
)
