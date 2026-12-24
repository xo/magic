// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the filters of src/codec/rar50/encoder.rs and
// src/codec/filters.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package pack50

import (
	"encoding/binary"
	"errors"
	"math"
	"slices"
)

// Kind is the kind of a filter.
type Kind uint8

// The filters of RAR 5.
const (
	// Delta puts every nth byte together, and keeps the differences.
	Delta Kind = iota
	// E8 turns the targets of x86 calls into addresses.
	E8
	// E8E9 is E8 for calls and jumps.
	E8E9
	// ARM turns the targets of ARM branches into addresses.
	ARM
)

// MaxChannels is the most channels of a Delta filter.
const MaxChannels = 32

// filterReach is the first offset in a member that a filter cannot reach.
const filterReach = math.MaxUint32

// Filter is a filter and the bytes of the member that it covers.
type Filter struct {
	Kind Kind
	// Channels is the number of channels of a Delta filter, from 1 to 32.
	Channels int
	// Start and End are offsets in the member. If both are 0, the filter
	// covers the whole member.
	Start, End int64
}

// Errors of a filter that the writer asks for.
var (
	errRange    = errors.New("rar: the range of a filter is not in its member")
	errChannels = errors.New("rar: a delta filter has 1 to 32 channels")
	errKind     = errors.New("rar: RAR 5 does not have this filter")
	errOffset   = errors.New("rar: a filter starts after the first 4 GiB")
)

// check tells what is wrong with the settings of f, if anything.
func (f *Filter) check() error {
	switch f.Kind {
	case Delta:
		if f.Channels < 1 || f.Channels > MaxChannels {
			return errChannels
		}
	case E8, E8E9, ARM:
	default:
		return errKind
	}
	return nil
}

// span gives the range of f in a member of n bytes.
func (f *Filter) span(n int64) (start, end int64) {
	if f.Start == 0 && f.End == 0 {
		return 0, n
	}
	return f.Start, f.End
}

// within gives the range of f in data of n bytes.
func (f *Filter) within(n int) (start, end int, err error) {
	a, b := f.span(int64(n))
	if a < 0 || a >= b || b > int64(n) {
		return 0, 0, errRange
	}
	return int(a), int(b), nil
}

// ranged gives the filter of the same kind for another range.
func (f Filter) ranged(start, end int64) Filter {
	f.Start, f.End = start, end
	return f
}

// segment is a part of a run that belongs to one member. offset is where the
// part starts in this member.
type segment struct {
	start, end int
	offset     int64
}

// applyFilter transforms data, which starts at offset in its member.
func applyFilter(f Filter, data []byte, offset int64) error {
	if offset > math.MaxUint32 {
		return errOffset
	}
	switch f.Kind {
	case Delta:
		if f.Channels < 1 || f.Channels > MaxChannels {
			return errChannels
		}
		encodeDelta(data, f.Channels)
	case E8, E8E9:
		encodeX86(data, uint32(offset), f.Kind == E8E9)
	case ARM:
		encodeARM(data, uint32(offset))
	default:
		return errKind
	}
	return nil
}

// filterBlocks transforms data and puts the records of the filters in blocks.
// It cuts each filter at each blockSize bytes of a block, and each piece is
// transformed alone, because a reader keeps the bytes of a record twice.
func filterBlocks(data []byte, blocks []block, filters []Filter, segments []segment) error {
	type placed struct {
		Filter
		start, end int
		offset     int64
	}
	all := make([]placed, 0, len(filters))
	for _, f := range filters {
		start, end, err := f.within(len(data))
		if err != nil {
			return err
		}
		i := slices.IndexFunc(segments, func(s segment) bool {
			return s.start <= start && end <= s.end
		})
		if i < 0 {
			return errRange
		}
		all = append(all, placed{f, start, end, segments[i].offset + int64(start-segments[i].start)})
	}
	at := 0
	for i := range blocks {
		b := &blocks[i]
		for cell := at; cell < b.end; cell += blockSize {
			cellEnd := min(cell+blockSize, b.end)
			for _, f := range all {
				start, end := max(f.start, cell), min(f.end, cellEnd)
				if start >= end {
					continue
				}
				if err := applyFilter(f.Filter, data[start:end], f.offset+int64(start-f.start)); err != nil {
					return err
				}
				b.records = append(b.records, record{
					offset: start - at, length: end - start, kind: f.Kind, channels: f.Channels,
				})
			}
		}
		at = b.end
	}
	return nil
}

func encodeDelta(data []byte, channels int) {
	src := append([]byte(nil), data...)
	i := 0
	for c := range channels {
		var prev byte
		for at := c; at < len(src); at += channels {
			data[i] = prev - src[at]
			prev = src[at]
			i++
		}
	}
}

// x86Size is the size of the file that the x86 filters assume.
const x86Size = 1 << 24

func encodeX86(data []byte, offset uint32, e9 bool) {
	mask := byte(0xff)
	if e9 {
		mask = 0xfe
	}
	for i := 0; i+4 < len(data); i++ {
		if data[i]&mask != 0xe8 {
			continue
		}
		pos := (offset + uint32(i) + 1) % x86Size
		arg := data[i+1 : i+5]
		addr := binary.LittleEndian.Uint32(arg)
		if v := addr + pos; v < x86Size {
			binary.LittleEndian.PutUint32(arg, v)
		} else if v := addr - x86Size; v&0x8000_0000 != 0 && (v+pos)&0x8000_0000 == 0 {
			binary.LittleEndian.PutUint32(arg, v)
		}
		i += 4
	}
}

func encodeARM(data []byte, offset uint32) {
	for i := 0; i+3 < len(data); i += 4 {
		if data[i+3] != 0xeb {
			continue
		}
		v := uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16
		v += (offset + uint32(i)) / 4
		data[i], data[i+1], data[i+2] = byte(v), byte(v>>8), byte(v>>16)
	}
}
