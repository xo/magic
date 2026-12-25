package xz

import (
	"encoding/binary"
	"math/bits"
)

// This file translates the filters of liblzma that can come before LZMA2,
// from xz 5.8.5: src/liblzma/delta/delta_decoder.c, and simple_coder.c,
// simple_decoder.c, x86.c, powerpc.c, ia64.c, arm.c, armthumb.c, sparc.c,
// arm64.c and riscv.c of src/liblzma/simple. They are under the license 0BSD,
// which asks for no notice. The filters decode only.
//
// A filter for machine code turns the absolute address of a jump or a call
// back into a relative one. It needs a few bytes after an instruction to
// know that the instruction is whole, so it holds back bytes at the end.
// liblzma gives those bytes only when it reaches the end of the block.

// The IDs of the filters. An ID that is not here is not supported.
const (
	filterDelta   = 0x03
	filterX86     = 0x04
	filterPowerPC = 0x05
	filterIA64    = 0x06
	filterARM     = 0x07
	filterThumb   = 0x08
	filterSPARC   = 0x09
	filterARM64   = 0x0a
	filterRISCV   = 0x0b
	filterLZMA2   = 0x21
)

// filter is a filter as the header of a block gives it.
type filter struct {
	id    uint64
	start uint32 // the address of the first byte, for machine code
	dist  int    // the distance of delta
}

// convert decodes the instructions at the start of b, which is at the
// address ip, and returns how many bytes it finished.
type convert func(b []byte, ip uint32) int

// machine is what simple_coder_init of liblzma gets for a filter.
type machine struct {
	convert    convert
	unfinished int    // the most bytes that convert does not finish, plus one
	align      uint32 // the start offset must be a multiple of this
}

// machineOf returns the filter for machine code with the ID id.
func machineOf(id uint64) (machine, bool) {
	switch id {
	case filterX86:
		return machine{newX86(), 5, 1}, true
	case filterPowerPC:
		return machine{powerPC, 4, 4}, true
	case filterIA64:
		return machine{ia64, 16, 16}, true
	case filterARM:
		return machine{arm, 4, 4}, true
	case filterThumb:
		return machine{thumb, 4, 2}, true
	case filterSPARC:
		return machine{sparc, 4, 4}, true
	case filterARM64:
		return machine{arm64, 4, 4}, true
	case filterRISCV:
		return machine{riscv, 8, 2}, true
	}
	return machine{}, false
}

// newFilter reads the properties of a filter, as lzma_properties_decode.
func newFilter(id uint64, props []byte) (filter, error) {
	f := filter{id: id}
	if id == filterDelta {
		if len(props) != 1 {
			return f, errOptions
		}
		f.dist = int(props[0]) + 1
		return f, nil
	}
	if _, ok := machineOf(id); !ok {
		return f, errOptions
	}
	switch len(props) {
	case 0:
	case 4:
		f.start = binary.LittleEndian.Uint32(props)
	default:
		return f, errOptions
	}
	return f, nil
}

// aligned reports whether the start offset of f is one that liblzma allows.
func (f filter) aligned() bool {
	m, ok := machineOf(f.id)
	return !ok || f.start%m.align == 0
}

// coder is lzma_next_coder of liblzma. code gives data until out is full or
// there is no more data, and returns the number of bytes. end reports that
// the data of the block is complete.
type coder interface {
	code(out []byte) (n int, end bool, err error)
}

// coderOf returns the coder that runs f on the data of next.
func (f filter) coderOf(next coder) coder {
	if m, ok := machineOf(f.id); ok {
		return &simple{next: next, convert: m.convert, ip: f.start, held: make([]byte, 2*m.unfinished)}
	}
	return &delta{next: next, dist: f.dist}
}

// delta is lzma_delta_coder: it adds to each byte the byte that comes dist
// bytes before it.
type delta struct {
	next    coder
	dist    int
	pos     byte
	history [256]byte
}

// code is delta_decode.
func (d *delta) code(out []byte) (int, bool, error) {
	n, end, err := d.next.code(out)
	if err != nil {
		return 0, false, err
	}
	for i := range out[:n] {
		out[i] += d.history[byte(d.dist)+d.pos]
		d.history[d.pos] = out[i]
		d.pos--
	}
	return n, end, nil
}

// simple is lzma_simple_coder: it runs a filter for machine code. held keeps
// the bytes that the filter did not finish, and has room for twice as many,
// so that more data can finish them.
type simple struct {
	next    coder
	convert convert
	ip      uint32
	end     bool // next reached the end of its data

	held     []byte
	pos      int // held[pos:filtered] is finished and not given
	filtered int
	size     int // held[filtered:size] is not finished
}

// run calls the filter on b.
func (s *simple) run(b []byte) int {
	n := s.convert(b, s.ip)
	s.ip += uint32(n)
	return n
}

// fill gets more data from the next coder.
func (s *simple) fill(b []byte) (int, error) {
	n, end, err := s.next.code(b)
	s.end = end
	return n, err
}

// code is simple_code.
func (s *simple) code(out []byte) (int, bool, error) {
	n := 0
	if s.pos < s.filtered {
		n = copy(out, s.held[s.pos:s.filtered])
		s.pos += n
		switch {
		case s.pos < s.filtered:
			return n, false, nil
		case s.end:
			return n, true, nil
		}
	}
	s.filtered = 0
	if held := s.size - s.pos; len(out)-n > held || held == 0 {
		// Decode into out, and take back what the filter did not finish.
		start := n
		n += copy(out[n:], s.held[s.pos:s.size])
		c, err := s.fill(out[n:])
		if err != nil {
			return 0, false, err
		}
		n += c
		rest := n - start - s.run(out[start:n])
		s.pos, s.size = 0, 0
		if !s.end {
			n -= rest
			s.size = copy(s.held, out[n:n+rest])
		}
	} else if s.pos > 0 {
		s.size = copy(s.held, s.held[s.pos:s.size])
		s.pos = 0
	}
	if s.size > 0 {
		// Get enough data to finish those bytes, and give what fits.
		c, err := s.fill(s.held[s.size:])
		if err != nil {
			return 0, false, err
		}
		s.size += c
		s.filtered = s.run(s.held[:s.size])
		if s.end {
			s.filtered = s.size
		}
		s.pos = copy(out[n:], s.held[:s.filtered])
		n += s.pos
	}
	return n, s.end && s.pos == s.size, nil
}

// newX86 returns x86_code, with the state that it keeps between calls.
func newX86() convert {
	// mask has a bit for each of the last three bytes that is the first byte
	// of a call or a jump, and is not in an address that x86 changed.
	var mask uint32
	edge := func(b byte) bool { return b == 0 || b == 0xff }
	return func(b []byte, ip uint32) int {
		size := len(b) - 4
		if size <= 0 {
			return 0
		}
		i, last := 0, 0
		// age shifts the mask by the bytes since the last call of age.
		age := func() {
			mask >>= min(uint(i-last), 4)
			last = i
		}
		for ; i < size; i++ {
			if b[i]&0xfe != 0xe8 {
				continue
			}
			age()
			if !edge(b[i+4]) || mask != 0 && (mask > 4 || mask == 3 || edge(b[i+1+int(mask>>1)])) {
				mask |= 1 << 3
				continue
			}
			pc := ip + uint32(i) + 5
			dest := binary.LittleEndian.Uint32(b[i+1:]) - pc
			if mask != 0 {
				if shift := mask & 6 << 2; edge(byte(dest >> shift)) {
					dest ^= 0x100<<shift - 1
					dest -= pc
				}
			}
			dest &= 0x01ffffff
			dest |= -(dest & 0x01000000)
			binary.LittleEndian.PutUint32(b[i+1:], dest)
			i += 4
		}
		age()
		return i
	}
}

// powerPC is powerpc_code.
func powerPC(b []byte, ip uint32) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		v := binary.BigEndian.Uint32(b[i:])
		if v&0xfc000003 == 0x48000001 {
			v = 0x48000001 | (v-ip-uint32(i))&0x03fffffc
			binary.BigEndian.PutUint32(b[i:], v)
		}
	}
	return i
}

// ia64 is ia64_code.
func ia64(b []byte, ip uint32) int {
	// branches has a bit for each slot of a bundle that can hold a branch, by
	// the template of the bundle.
	const branches = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" +
		"\x04\x04\x06\x06\x00\x00\x07\x07\x04\x04\x00\x00\x04\x04\x00\x00"
	i := 0
	for ; i+16 <= len(b); i += 16 {
		mask := branches[b[i]&0x1f]
		for slot := range 3 {
			if mask>>slot&1 == 0 {
				continue
			}
			bit := 5 + 41*slot
			at, shift := b[i+bit/8:][:6], bit%8
			v := uint64(binary.LittleEndian.Uint32(at)) | uint64(binary.LittleEndian.Uint16(at[4:]))<<32
			inst := v >> shift
			if inst>>37&0xf != 0x5 || inst>>9&0x7 != 0 {
				continue
			}
			addr := uint32(inst>>13&0xfffff|inst>>36&1<<20) << 4
			addr = (addr - ip - uint32(i)) >> 4
			inst &^= 0x8fffff << 13
			inst |= uint64(addr&0xfffff)<<13 | uint64(addr&0x100000)<<(36-20)
			v = v&(1<<shift-1) | inst<<shift
			binary.LittleEndian.PutUint32(at, uint32(v))
			binary.LittleEndian.PutUint16(at[4:], uint16(v>>32))
		}
	}
	return i
}

// arm is arm_code.
func arm(b []byte, ip uint32) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		v := binary.LittleEndian.Uint32(b[i:])
		if v>>24 == 0xeb {
			v = 0xeb<<24 | (v<<2-ip-uint32(i)-8)>>2&0xffffff
			binary.LittleEndian.PutUint32(b[i:], v)
		}
	}
	return i
}

// thumb is armthumb_code.
func thumb(b []byte, ip uint32) int {
	i := 0
	for ; i+4 <= len(b); i += 2 {
		hi, lo := binary.LittleEndian.Uint16(b[i:]), binary.LittleEndian.Uint16(b[i+2:])
		if hi>>11 != 0x1e || lo>>11 != 0x1f {
			continue
		}
		addr := (uint32(hi&0x7ff)<<11 | uint32(lo&0x7ff)) << 1
		addr = (addr - ip - uint32(i) - 4) >> 1
		binary.LittleEndian.PutUint16(b[i:], 0xf000|uint16(addr>>11&0x7ff))
		binary.LittleEndian.PutUint16(b[i+2:], 0xf800|uint16(addr&0x7ff))
		i += 2
	}
	return i
}

// sparc is sparc_code.
func sparc(b []byte, ip uint32) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		v := binary.BigEndian.Uint32(b[i:])
		if v>>22 != 0x100 && v>>22 != 0x1ff {
			continue
		}
		v = (v<<2 - ip - uint32(i)) >> 2
		v = -(v>>22&1)<<22&0x3fffffff | v&0x3fffff | 0x40000000
		binary.BigEndian.PutUint32(b[i:], v)
	}
	return i
}

// arm64 is arm64_code.
func arm64(b []byte, ip uint32) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		pc := ip + uint32(i)
		v := binary.LittleEndian.Uint32(b[i:])
		switch {
		case v>>26 == 0x25: // BL
			v = 0x94000000 | (v-pc>>2)&0x03ffffff
		case v&0x9f000000 == 0x90000000: // ADRP
			addr := v>>29&3 | v>>3&0x001ffffc
			if (addr+0x00020000)&0x001c0000 != 0 {
				continue
			}
			addr -= pc >> 12
			v = v&0x9000001f | addr&3<<29 | addr&0x0003fffc<<3 | -(addr&0x00020000)&0x00e00000
		default:
			continue
		}
		binary.LittleEndian.PutUint32(b[i:], v)
	}
	return i
}

// riscv is riscv_decode.
func riscv(b []byte, ip uint32) int {
	const auipc, x2 = 0x17, 2 << 7
	i := 0
	for ; i+8 <= len(b); i += 2 {
		v := binary.LittleEndian.Uint32(b[i:])
		pc := ip + uint32(i)
		switch {
		case v&0xff == 0xef: // JAL, with x1 or x5 for the return address
			if v>>8&0x0d != 0 {
				continue
			}
			addr := v>>12&0xf<<17 | v>>16&0xff<<9 | v>>24<<1
			addr -= pc
			v = v&0xfff | addr>>12&0xff<<12 | addr>>11&1<<20 | addr>>1&0x3ff<<21 | addr>>20&1<<31
			binary.LittleEndian.PutUint32(b[i:], v)
			i += 4 - 2
			continue
		case v&0x7f != auipc:
			continue
		}
		// AUIPC, and the instruction that uses its result.
		next := binary.LittleEndian.Uint32(b[i+4:])
		if v&0xe80 != 0 {
			// The encoder wrote a pair with x2 in the place of a pair that it
			// changed, so it changed a pair with x2 in another way. This is
			// that way back.
			if (v<<8^(next-3))&0xf8003 != 0 {
				i += 6 - 2
				continue
			}
			v, next = auipc|x2|next<<12, v&0xfffff000+next>>20
		} else {
			reg := v >> 27
			if (v-(3<<12|x2|auipc))<<18 >= reg&0x1d {
				i += 4 - 2
				continue
			}
			addr := bits.ReverseBytes32(next) - pc
			v, next = auipc|reg<<7|(addr+0x800)&0xfffff000, v>>12|addr<<20
		}
		binary.LittleEndian.PutUint32(b[i:], v)
		binary.LittleEndian.PutUint32(b[i+4:], next)
		i += 8 - 2
	}
	return i
}
