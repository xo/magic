// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/codec/filters.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package codec

import "encoding/binary"

// x86FileSize is the size of the file that the x86 filters assume.
const x86FileSize = 0x0100_0000

// decodeX86 undoes the E8 filter, or the E8E9 filter, on data that starts at
// offset. RAR 5 counts the offset modulo 16 MiB, and wrap asks for that.
func decodeX86(data []byte, offset uint32, e9, wrap bool) {
	mask := byte(0xff)
	if e9 {
		mask = 0xfe
	}
	for i := 0; i+4 < len(data); i++ {
		if data[i]&mask != 0xe8 {
			continue
		}
		pos := offset + uint32(i) + 1
		if wrap {
			pos %= x86FileSize
		}
		arg := data[i+1 : i+5]
		addr := binary.LittleEndian.Uint32(arg)
		switch {
		case addr < x86FileSize:
			binary.LittleEndian.PutUint32(arg, addr-pos)
		case addr&0x8000_0000 != 0 && (addr+pos)&0x8000_0000 == 0:
			binary.LittleEndian.PutUint32(arg, addr+x86FileSize)
		}
		i += 4
	}
}

// decodeARM undoes the ARM filter on data that starts at offset.
func decodeARM(data []byte, offset uint32) {
	for i := 0; i+3 < len(data); i += 4 {
		if data[i+3] != 0xeb {
			continue
		}
		v := uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16
		v -= (offset + uint32(i)) / 4
		data[i], data[i+1], data[i+2] = byte(v), byte(v>>8), byte(v>>16)
	}
}

// decodeDelta undoes the delta filter of src into dst, which has the same
// length. src holds the differences of each channel one after the other.
func decodeDelta(dst, src []byte, channels int) {
	i := 0
	for c := range channels {
		var prev byte
		for at := c; at < len(dst); at += channels {
			prev -= src[i]
			i++
			dst[at] = prev
		}
	}
}
