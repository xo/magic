// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rar29/standard_filters.rs of the crate rars,
// and the decoders of src/codec/filters.rs, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package unpack

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
)

// filterKind is one of the filters that RAR 2.9 writes, or a program of its
// own. The archive holds each as a program for the RARVM.
type filterKind uint8

const (
	filterVM filterKind = iota
	filterE8
	filterE8E9
	filterItanium
	filterDelta
	filterRGB
	filterAudio
)

const (
	maxDeltaChannels = 1024
	maxAudioChannels = 128
	// x86FileSize is the size of a file that the addresses of the x86 filters
	// wrap in.
	x86FileSize = 1 << 24
)

var (
	errChannels = corrupt("the number of channels of a filter is invalid")
	errRGB      = corrupt("the parameters of an RGB filter are invalid")
)

// identifyFilter gives the standard filter that a program is, or filterVM.
func identifyFilter(code []byte) filterKind {
	switch len(code) {
	case 29, 53, 57, 120, 149, 216:
	default:
		return filterVM
	}
	switch crc32.ChecksumIEEE(code) {
	case 0xad576887:
		return filterE8
	case 0x3cd7e57e:
		return filterE8E9
	case 0x3769893f:
		return filterItanium
	case 0x0e06077d:
		return filterDelta
	case 0x1c2c5dc8:
		return filterRGB
	case 0xbc85e701:
		return filterAudio
	}
	return filterVM
}

// applyStandard undoes a standard filter on the block, which starts at offset
// in the member.
func (d *Decoder29) applyStandard(f *filter, offset uint32) error {
	kind := d.programs[f.program].kind
	switch kind {
	case filterE8, filterE8E9:
		decodeX86(d.block, offset, kind == filterE8E9)
		return nil
	case filterItanium:
		decodeItanium(d.block, offset)
		return nil
	}
	if cap(d.spare) < len(d.block) {
		d.spare = make([]byte, len(d.block))
	}
	out := d.spare[:len(d.block)]
	switch kind {
	case filterDelta:
		if f.regs[0] == 0 || f.regs[0] > maxDeltaChannels {
			return errChannels
		}
		decodeDelta(out, d.block, int(f.regs[0]))
	case filterRGB:
		n := uint32(len(d.block))
		if f.regs[0] < 3 || f.regs[1] > 2 {
			return errRGB
		}
		width := f.regs[0] - 3
		if n < 3 || width == 0 || width%3 != 0 || width > n {
			return errRGB
		}
		decodeRGB(out, d.block, int(width), int(f.regs[1]))
	case filterAudio:
		if f.regs[0] == 0 || f.regs[0] > maxAudioChannels {
			return errChannels
		}
		decodeAudio(out, d.block, int(f.regs[0]))
	}
	d.block, d.spare = out, d.block
	return nil
}

// decodeX86 turns the absolute addresses of calls back into distances.
func decodeX86(data []byte, offset uint32, jumps bool) {
	for pos := 0; pos < len(data)-4; pos += 5 {
		if jumps {
			for pos < len(data)-4 && data[pos]&0xfe != 0xe8 {
				pos++
			}
			if pos == len(data)-4 {
				return
			}
		} else {
			i := bytes.IndexByte(data[pos:len(data)-4], 0xe8)
			if i < 0 {
				return
			}
			pos += i
		}
		at := offset + uint32(pos) + 1
		field := data[pos+1 : pos+5]
		addr := binary.LittleEndian.Uint32(field)
		if addr < x86FileSize {
			binary.LittleEndian.PutUint32(field, addr-at)
		} else if addr>>31 != 0 && (addr+at)>>31 == 0 {
			binary.LittleEndian.PutUint32(field, addr+x86FileSize)
		}
	}
}

// decodeItanium turns the absolute addresses of calls back into distances. It
// leaves out the last 21 bytes, which may not be a whole bundle.
func decodeItanium(data []byte, offset uint32) {
	offset >>= 4
	for pos := 0; pos < len(data)-21; pos += 16 {
		slot := uint32(0x334b0000) >> (data[pos] & 0x1e) & 3
		if slot != 0 {
			for slot++; slot <= 4; slot++ {
				field := data[pos+int(slot)*5-8:][:4]
				if field[3]>>slot&15 == 5 {
					raw := binary.LittleEndian.Uint32(field)
					addr := (raw>>slot - offset) & 0xfffff
					binary.LittleEndian.PutUint32(field, raw&^(0xfffff<<slot)|addr<<slot)
				}
			}
		}
		offset++
	}
}

// decodeDelta puts the bytes of each channel back in turn, and sums them.
func decodeDelta(out, data []byte, channels int) {
	src := 0
	for c := range channels {
		prev := byte(0)
		for i := c; i < len(out); i += channels {
			prev -= data[src]
			src++
			out[i] = prev
		}
	}
}

// decodeRGB undoes the filter of a bitmap whose lines have width bytes. red is
// the position of the first color that has green taken off.
func decodeRGB(out, data []byte, width, red int) {
	src := 0
	for c := range 3 {
		prev := byte(0)
		for i := c; i < len(out); i += 3 {
			if i >= width+3 {
				prev = predictRGB(prev, out[i-width], out[i-width-3])
			}
			prev -= data[src]
			src++
			out[i] = prev
		}
	}
	for i := red; i < len(out)-2; i += 3 {
		out[i] += out[i+1]
		out[i+2] += out[i+1]
	}
}

// predictRGB gives the one of three neighbors that is nearest to a plane
// through them, as the Paeth filter of PNG does.
func predictRGB(left, up, corner byte) byte {
	a := abs(int32(up) - int32(corner))
	b := abs(int32(left) - int32(corner))
	c := abs(int32(left) + int32(up) - 2*int32(corner))
	switch {
	case a <= b && a <= c:
		return left
	case b <= c:
		return up
	}
	return corner
}

// decodeAudio undoes the filter of samples.
func decodeAudio(out, data []byte, channels int) {
	src := 0
	for c := range channels {
		var prev byte
		var delta, d1, d2, d3 int32
		var k [3]int32
		var dif [7]uint32
		count := 0
		for i := c; i < len(out); i += channels {
			d3 = d2
			d2 = delta - d1
			d1 = delta
			predicted := (8*int32(prev) + k[0]*d1 + k[1]*d2 + k[2]*d3) >> 3
			v := data[src]
			src++
			cur := byte(predicted) - v
			out[i] = cur
			delta = int32(int8(cur - prev))
			prev = cur
			d := int32(int8(v)) << 3
			dif[0] += abs(d)
			dif[1] += abs(d - d1)
			dif[2] += abs(d + d1)
			dif[3] += abs(d - d2)
			dif[4] += abs(d + d2)
			dif[5] += abs(d - d3)
			dif[6] += abs(d + d3)
			if count&31 == 0 {
				adapt(k[:], dif[:])
			}
			count++
		}
	}
}
