//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// This file translates the decoder of src/liblzma/simple/riscv.c of XZ Utils
// 5.8, which is under the BSD Zero Clause License (SPDX 0BSD). 7-Zip and xz
// use the same filter for RISC-V.

package archive

import "encoding/binary"

// szIDRISCV is the identifier of the filter RISCV, as 7z l -slt shows it.
const szIDRISCV = "\x0B"

// newSzRISCV makes the filter RISCV. Its properties are empty, or the
// position of the start in 4 bytes, a multiple of 2. 7-Zip 26.06 rejects the
// other properties.
func newSzRISCV(props []byte) (szConverter, bool) {
	f := &szBranch{conv: szRISCVConvert}
	switch len(props) {
	case 0:
	case 4:
		f.ip = binary.LittleEndian.Uint32(props)
		if f.ip&1 != 0 {
			return nil, false
		}
	default:
		return nil, false
	}
	return f, true
}

// szRISCVConvert is riscv_decode of riscv.c. An instruction starts at a
// multiple of 2 bytes, in little-endian order. The filter changes two kinds:
//
//   - A JAL that saves its return address in x1 or x5 holds an absolute
//     address, in the order of bits of a big-endian number.
//   - An AUIPC and the instruction after it, which uses its register, hold an
//     absolute address in the second word, as a big-endian number. The first
//     word is then an AUIPC of x2 that holds the second instruction. A pair
//     that the encoder found in this form, before it changed anything, is
//     stored as a false pair with another register.
func szRISCVConvert(b []byte, ip uint32) int {
	const (
		auipc   = 0x17
		pageLow = 0xFFF
	)
	i := 0
	for ; i+8 <= len(b); i += 2 {
		if b[i] == 0xEF {
			if b[i+1]&0x0D == 0 {
				szRISCVJAL(b[i:i+4], ip+uint32(i))
				i += 2
			}
			continue
		}
		if b[i]&0x7F != auipc {
			continue
		}
		inst := binary.LittleEndian.Uint32(b[i:])
		var inst2 uint32
		if inst&0xE80 != 0 {
			// The register is not x0 or x2: the pair is false, or the
			// encoder did not change it.
			inst2 = binary.LittleEndian.Uint32(b[i+4:])
			if (inst<<8^(inst2-3))&0xF8003 != 0 {
				i += 4
				continue
			}
			addr := inst&^pageLow + inst2>>20
			inst = auipc | 2<<7 | inst2<<12
			inst2 = addr
		} else {
			// The high 5 bits are the register of the second instruction.
			rs1 := inst >> 27
			if (inst-0x3117)<<18 >= rs1&0x1D {
				i += 2
				continue
			}
			addr := binary.BigEndian.Uint32(b[i+4:]) - (ip + uint32(i))
			inst2 = inst>>12 | addr<<20
			// The second instruction extends the sign of its 12 bits.
			inst = auipc | rs1<<7 | (addr+0x800)&^pageLow
		}
		binary.LittleEndian.PutUint32(b[i:], inst)
		binary.LittleEndian.PutUint32(b[i+4:], inst2)
		i += 6
	}
	return i
}

// szRISCVJAL makes the address of the JAL in the 4 bytes of b relative to pc.
func szRISCVJAL(b []byte, pc uint32) {
	addr := uint32(b[1]&0xF0)<<13 | uint32(b[2])<<9 | uint32(b[3])<<1
	addr -= pc
	b[1] = b[1]&0x0F | byte(addr>>8)&0xF0
	b[2] = byte(addr>>16)&0x0F | byte(addr>>7)&0x10 | byte(addr<<4)&0xE0
	b[3] = byte(addr>>4)&0x7F | byte(addr>>13)&0x80
}
