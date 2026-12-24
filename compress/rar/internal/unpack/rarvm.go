// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/rarvm.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package unpack

import (
	"encoding/binary"
	"math"
	"slices"
)

// The memory of the RARVM. The global data lies in it, and starts with the
// data of the system.
const (
	vmMemorySize = 0x40000
	vmMask       = vmMemorySize - 1
	vmGlobalBase = 0x3c000
	vmGlobalSize = 0x2000
	vmSystemSize = 64
	vmMaxStatic  = vmMemorySize - vmGlobalBase
)

// The limits on the work of the filter programs that are not standard ones.
const (
	// vmMaxInstructions is the most that one run can execute.
	vmMaxInstructions = 25_000_000
	// vmWorkPerByte is what the programs can execute for each byte that they
	// filter. The floors come on top of it, for a member and for an extraction.
	vmWorkPerByte  = 512
	vmMemberFloor  = 1 << 20
	vmArchiveFloor = 1 << 22
)

var (
	errVMLimit     = corrupt("a filter program runs for too long")
	errVMWork      = corrupt("the filter programs run for too long for the bytes that they filter")
	errVMChecksum  = corrupt("the checksum of a filter program does not match")
	errVMStatic    = corrupt("the static data of a filter program is too large")
	errVMInput     = corrupt("the block of a filter program is too large")
	errVMImmediate = corrupt("a filter program writes to a constant")
)

// vmWork is what filter programs may still execute.
type vmWork struct {
	granted, used uint64
}

// VMBudget lets the filter programs run that are not standard ones, and limits
// what they execute: 512 instructions for each byte that they filter, and 4 Mi
// more. All members of one extraction share one budget. It is not safe for
// concurrent use.
//
// Such a program is code from the archive. It has no access to anything but its
// own memory, but it can cost much more time than the standard filters. WinRAR
// and unrar do not run it since version 5.
type VMBudget struct {
	work vmWork
}

// NewVMBudget makes the budget of one extraction.
func NewVMBudget() *VMBudget {
	return &VMBudget{work: vmWork{granted: vmArchiveFloor}}
}

// take grants the work for n more bytes to the budget and to a member, and
// takes what the next run may execute.
func (b *VMBudget) take(member *vmWork, n int64) int {
	member.granted += vmWorkPerByte * uint64(n)
	b.work.granted += vmWorkPerByte * uint64(n)
	limit := min(member.granted-member.used, b.work.granted-b.work.used, vmMaxInstructions)
	return int(limit)
}

// spend counts the work of a run.
func (b *VMBudget) spend(member *vmWork, limit, used int) {
	used = min(used, limit)
	member.used += uint64(used)
	b.work.used += uint64(used)
}

// The operations of the RARVM.
const (
	opMov = iota
	opCmp
	opAdd
	opSub
	opJz
	opJnz
	opInc
	opDec
	opJmp
	opXor
	opAnd
	opOr
	opTest
	opJs
	opJns
	opJb
	opJbe
	opJa
	opJae
	opPush
	opPop
	opCall
	opRet
	opNot
	opShl
	opShr
	opSar
	opNeg
	opPusha
	opPopa
	opPushf
	opPopf
	opMovzx
	opMovsx
	opXchg
	opMul
	opDiv
	opAdc
	opSbb
	opPrint
)

// The properties of an operation: the number of its operands, and flags.
const (
	hasByteMode = 4
	isJump      = 8
)

var opInfo = [...]uint8{
	opMov: 2 | hasByteMode, opCmp: 2 | hasByteMode, opAdd: 2 | hasByteMode, opSub: 2 | hasByteMode,
	opJz: 1 | isJump, opJnz: 1 | isJump, opInc: 1 | hasByteMode, opDec: 1 | hasByteMode,
	opJmp: 1 | isJump, opXor: 2 | hasByteMode, opAnd: 2 | hasByteMode, opOr: 2 | hasByteMode,
	opTest: 2 | hasByteMode, opJs: 1 | isJump, opJns: 1 | isJump, opJb: 1 | isJump,
	opJbe: 1 | isJump, opJa: 1 | isJump, opJae: 1 | isJump, opPush: 1,
	opPop: 1, opCall: 1 | isJump, opRet: 0, opNot: 1 | hasByteMode,
	opShl: 2 | hasByteMode, opShr: 2 | hasByteMode, opSar: 2 | hasByteMode, opNeg: 1 | hasByteMode,
	opPusha: 0, opPopa: 0, opPushf: 0, opPopf: 0,
	opMovzx: 2, opMovsx: 2, opXchg: 2 | hasByteMode, opMul: 2 | hasByteMode,
	opDiv: 2 | hasByteMode, opAdc: 2 | hasByteMode, opSbb: 2 | hasByteMode, opPrint: 0,
}

// The kinds of operand.
const (
	inRegister = iota
	immediate
	inMemory // At the register plus the value.
	inMemoryAbs
)

type operand struct {
	kind  uint8
	reg   uint8
	value uint32
}

type instruction struct {
	op       uint8
	byteMode bool
	a, b     operand
}

// vmProgram is a program that was parsed.
type vmProgram struct {
	static []byte
	code   []instruction
}

func parseProgram(blob []byte) (*vmProgram, error) {
	sum := byte(0)
	for _, c := range blob {
		sum ^= c
	}
	if sum != 0 {
		return nil, errVMChecksum
	}
	var b bitReader
	b.setBytes(blob[1:])
	p := new(vmProgram)
	hasStatic, err := b.bits(1)
	if err != nil {
		return nil, err
	}
	if hasStatic != 0 {
		n, err := b.number()
		if err != nil {
			return nil, err
		}
		if n >= vmMaxStatic {
			return nil, errVMStatic
		}
		if p.static, err = b.bytes(int(n) + 1); err != nil {
			return nil, err
		}
	}
	for b.end-b.pos >= 8 {
		ins, err := parseInstruction(&b, len(p.code))
		if err != nil {
			// The bits of a last instruction that is not whole are padding.
			break
		}
		p.code = append(p.code, ins)
	}
	if n := len(p.code); n == 0 || p.code[n-1].op != opJmp && p.code[n-1].op != opRet {
		p.code = append(p.code, instruction{op: opRet})
	}
	return p, nil
}

func parseInstruction(b *bitReader, index int) (instruction, error) {
	var ins instruction
	long, err := b.bits(1)
	if err != nil {
		return ins, err
	}
	width := 3
	if long != 0 {
		width = 5
	}
	op, err := b.bits(width)
	if err != nil {
		return ins, err
	}
	ins.op = uint8(op + 8*long)
	info := opInfo[ins.op]
	if info&hasByteMode != 0 {
		v, err := b.bits(1)
		if err != nil {
			return ins, err
		}
		ins.byteMode = v != 0
	}
	if info&3 > 0 {
		if ins.a, err = parseOperand(b, ins.byteMode); err != nil {
			return ins, err
		}
		if info&isJump != 0 && ins.a.kind == immediate {
			ins.a.value = jumpTarget(ins.a.value, index)
		}
	}
	if info&3 > 1 {
		ins.b, err = parseOperand(b, ins.byteMode)
	}
	return ins, err
}

func parseOperand(b *bitReader, byteMode bool) (operand, error) {
	var o operand
	// The kind is a register for 1, a constant for 00, the memory at a register
	// for 010, at a register and a value for 0110, and at a value for 0111.
	bit := func() bool {
		v, e := b.bits(1)
		if e != nil {
			b.pos = b.end
		}
		return v != 0
	}
	register := func() (operand, error) {
		v, err := b.bits(3)
		o.reg = uint8(v)
		return o, err
	}
	switch {
	case bit():
		return register()
	case !bit():
		o.kind = immediate
		var err error
		if byteMode {
			o.value, err = b.bits(8)
		} else {
			o.value, err = b.number()
		}
		return o, err
	case !bit(): //nolint:gocritic // each call reads another bit
		o.kind = inMemory
		return register()
	case !bit(): //nolint:gocritic // each call reads another bit
		o.kind = inMemory
		if _, err := register(); err != nil {
			return o, err
		}
	default:
		o.kind = inMemoryAbs
	}
	var err error
	o.value, err = b.number()
	return o, err
}

// jumpTarget gives the index of the instruction that a constant names. A small
// one is a distance.
func jumpTarget(v uint32, index int) uint32 {
	if v >= 256 {
		return v - 256
	}
	switch {
	case v >= 136:
		v -= 264
	case v >= 16:
		v -= 8
	case v >= 8:
		v -= 16
	}
	return uint32(index) + v
}

// The flags of the RARVM.
const (
	flagC = 1
	flagZ = 2
	flagS = 1 << 31
)

// machine is the state of a run.
type machine struct {
	mem   [vmMemorySize]byte
	regs  [8]uint32
	flags uint32
}

// run executes a program, for at most limit instructions, and gives the number
// that it executed.
func (m *machine) run(p *vmProgram, input []byte, regs [7]uint32, globals []byte, offset, count uint32, limit int) (int, error) {
	if len(input) > vmGlobalBase {
		return 0, errVMInput
	}
	clear(m.mem[copy(m.mem[:], input):])
	n := copy(m.mem[vmGlobalBase:vmGlobalBase+vmGlobalSize], globals)
	// The data of the system must not overwrite the static data.
	copy(m.mem[vmGlobalBase+max(n, vmSystemSize):], p.static)
	m.store(vmGlobalBase+0x1c, uint32(len(input)))
	m.store(vmGlobalBase+0x20, 0)
	m.store(vmGlobalBase+0x24, offset)
	m.store(vmGlobalBase+0x28, 0)
	m.store(vmGlobalBase+0x2c, count)

	copy(m.regs[:], regs[:])
	m.regs[3] = vmGlobalBase
	m.regs[4] = uint32(len(input))
	m.regs[5] = count
	m.regs[6] = offset
	m.regs[7] = vmMemorySize
	m.flags = 0
	return m.execute(p.code, limit)
}

// output gives the bytes that the run left. They hold until the next run.
func (m *machine) output() []byte {
	pos := int(m.load(vmGlobalBase+0x20) & vmMask)
	n := int(m.load(vmGlobalBase+0x1c) & vmMask)
	if pos+n > vmMemorySize {
		return nil
	}
	return m.mem[pos : pos+n]
}

// globals gives the global data for the next run of the program.
func (m *machine) globals() []byte {
	n := min(m.load(vmGlobalBase+0x30), vmGlobalSize-vmSystemSize)
	return m.mem[vmGlobalBase : vmGlobalBase+vmSystemSize+int(n)]
}

func (m *machine) load(at uint32) uint32 {
	at &= vmMask
	if at <= vmMemorySize-4 {
		return binary.LittleEndian.Uint32(m.mem[at:])
	}
	v := uint32(0)
	for i := range uint32(4) {
		v |= uint32(m.mem[(at+i)&vmMask]) << (8 * i)
	}
	return v
}

func (m *machine) store(at, v uint32) {
	at &= vmMask
	if at <= vmMemorySize-4 {
		binary.LittleEndian.PutUint32(m.mem[at:], v)
		return
	}
	for i := range uint32(4) {
		m.mem[(at+i)&vmMask] = byte(v >> (8 * i))
	}
}

// at gives the address of an operand in memory.
func (m *machine) at(o *operand) uint32 {
	if o.kind == inMemory {
		return o.value + m.regs[o.reg&7]
	}
	return o.value
}

func (m *machine) read(o *operand, byteMode bool) uint32 {
	var v uint32
	switch o.kind {
	case inRegister:
		v = m.regs[o.reg&7]
	case immediate:
		v = o.value
	default:
		if byteMode {
			return uint32(m.mem[m.at(o)&vmMask])
		}
		return m.load(m.at(o))
	}
	if byteMode {
		v &= 0xff
	}
	return v
}

// write stores a value, and gives false for a constant.
func (m *machine) write(o *operand, v uint32, byteMode bool) bool {
	switch o.kind {
	case inRegister:
		if r := &m.regs[o.reg&7]; byteMode {
			*r = *r&^0xff | v&0xff
		} else {
			*r = v
		}
	case immediate:
		return false
	default:
		if byteMode {
			m.mem[m.at(o)&vmMask] = byte(v)
		} else {
			m.store(m.at(o), v)
		}
	}
	return true
}

func (m *machine) push(v uint32) {
	m.regs[7] -= 4
	m.store(m.regs[7], v)
}

func (m *machine) pop() uint32 {
	v := m.load(m.regs[7])
	m.regs[7] += 4
	return v
}

// setFlags sets the flags for a result.
func (m *machine) setFlags(v uint32, carry, byteMode bool) {
	switch {
	case v == 0:
		m.flags = flagZ
	case byteMode:
		// The flag of the sign is that of a byte, so no jump sees it, as in rars.
		m.flags = v & 0x80
	default:
		m.flags = v & flagS
	}
	if carry {
		m.flags |= flagC
	}
}

// jumps tells whether a jump is taken.
func (m *machine) jumps(op uint8) bool {
	switch op {
	case opJz:
		return m.flags&flagZ != 0
	case opJnz:
		return m.flags&flagZ == 0
	case opJs:
		return m.flags&flagS != 0
	case opJns:
		return m.flags&flagS == 0
	case opJb:
		return m.flags&flagC != 0
	case opJae:
		return m.flags&flagC == 0
	case opJbe:
		return m.flags&(flagC|flagZ) != 0
	case opJa:
		return m.flags&(flagC|flagZ) == 0
	}
	return true
}

func (m *machine) execute(code []instruction, limit int) (int, error) {
	ip := uint32(0)
	for n := 1; n <= limit; n++ {
		if int64(ip) >= int64(len(code)) {
			return n, nil
		}
		ins := &code[ip]
		ip++
		bm := ins.byteMode
		mask := uint32(math.MaxUint32)
		if bm {
			mask = 0xff
		}
		ok := true
		switch ins.op {
		case opMov:
			ok = m.write(&ins.a, m.read(&ins.b, bm), bm)
		case opCmp, opSub, opSbb:
			a, b := m.read(&ins.a, bm), m.read(&ins.b, bm)
			borrow := uint32(0)
			if ins.op == opSbb {
				borrow = m.flags & flagC
			}
			v := (a - b - borrow) & mask
			if ins.op != opCmp {
				ok = m.write(&ins.a, v, bm)
			}
			m.setFlags(v, uint64(a) < uint64(b)+uint64(borrow), bm)
		case opAdd, opAdc:
			a, b := m.read(&ins.a, bm), m.read(&ins.b, bm)
			carry := uint32(0)
			if ins.op == opAdc {
				carry = m.flags & flagC
			}
			v := (a + b + carry) & mask
			ok = m.write(&ins.a, v, bm)
			m.setFlags(v, uint64(a)+uint64(b)+uint64(carry) > uint64(mask), bm)
		case opInc:
			v := (m.read(&ins.a, bm) + 1) & mask
			ok = m.write(&ins.a, v, bm)
			m.setFlags(v, false, bm)
		case opDec:
			v := (m.read(&ins.a, bm) - 1) & mask
			ok = m.write(&ins.a, v, bm)
			m.setFlags(v, false, bm)
		case opXor, opAnd, opOr, opTest:
			a, b := m.read(&ins.a, bm), m.read(&ins.b, bm)
			var v uint32
			switch ins.op {
			case opXor:
				v = a ^ b
			case opOr:
				v = a | b
			default:
				v = a & b
			}
			if ins.op != opTest {
				ok = m.write(&ins.a, v, bm)
			}
			m.setFlags(v, false, bm)
		case opJz, opJnz, opJs, opJns, opJb, opJbe, opJa, opJae, opJmp:
			if m.jumps(ins.op) {
				if ip = m.read(&ins.a, false); int64(ip) >= int64(len(code)) {
					return n, nil
				}
			}
		case opPush:
			m.push(m.read(&ins.a, false))
		case opPop:
			ok = m.write(&ins.a, m.pop(), false)
		case opCall:
			m.push(ip)
			if ip = m.read(&ins.a, false); int64(ip) >= int64(len(code)) {
				return n, nil
			}
		case opRet:
			if m.regs[7] >= vmMemorySize {
				return n, nil
			}
			if ip = m.pop(); int64(ip) >= int64(len(code)) {
				return n, nil
			}
		case opNot:
			ok = m.write(&ins.a, ^m.read(&ins.a, bm)&mask, bm)
		case opShl, opShr, opSar:
			ok = m.shift(ins, mask)
		case opNeg:
			v := -m.read(&ins.a, bm) & mask
			ok = m.write(&ins.a, v, bm)
			m.setFlags(v, v != 0, bm)
		case opPusha:
			for _, v := range m.regs {
				m.push(v)
			}
		case opPopa:
			stack := m.regs[7]
			for i := range slices.Backward(m.regs[:]) {
				m.regs[i] = m.load(stack)
				stack += 4
			}
		case opPushf:
			m.push(m.flags)
		case opPopf:
			m.flags = m.pop()
		case opMovzx:
			ok = m.write(&ins.a, m.read(&ins.b, true), false)
		case opMovsx:
			ok = m.write(&ins.a, uint32(int32(int8(m.read(&ins.b, true)))), false)
		case opXchg:
			a, b := m.read(&ins.a, bm), m.read(&ins.b, bm)
			ok = m.write(&ins.a, b, bm) && m.write(&ins.b, a, bm)
		case opMul:
			ok = m.write(&ins.a, m.read(&ins.a, bm)*m.read(&ins.b, bm)&mask, bm)
		case opDiv:
			if by := m.read(&ins.b, bm); by != 0 {
				ok = m.write(&ins.a, m.read(&ins.a, bm)/by, bm)
			}
		case opPrint:
		}
		if !ok {
			return n, errVMImmediate
		}
	}
	return limit, errVMLimit
}

func (m *machine) shift(ins *instruction, mask uint32) bool {
	count := m.read(&ins.b, ins.byteMode)
	if count == 0 {
		return true
	}
	width := uint32(32)
	if ins.byteMode {
		width = 8
	}
	count = min(count, width)
	v := m.read(&ins.a, ins.byteMode)
	var out, last uint32
	switch ins.op {
	case opShl:
		out, last = v<<count, v>>(width-count)
	case opShr:
		out, last = v>>count, v>>(count-1)
	default:
		signed := int32(v)
		if ins.byteMode {
			signed = int32(int8(v))
		}
		out, last = uint32(signed>>count), v>>(count-1)
	}
	out &= mask
	ok := m.write(&ins.a, out, ins.byteMode)
	m.setFlags(out, last&1 != 0, ins.byteMode)
	return ok
}
