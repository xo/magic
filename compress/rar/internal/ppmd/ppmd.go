// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/ppmd.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: the pool of a model
// is a table of pieces, and not one mapping of the declared size.

// Package ppmd holds the PPMd model of RAR 2.9 to 4.x, variant H, with its
// decoder and its encoder.
//
// The model keeps its contexts and states in one pool of 12-byte units, above
// the raw text, as the reference does. A reference is an offset into the pool,
// and 0 is null. Input only chooses symbols, so the model stays consistent on
// corrupt data.
package ppmd

import (
	"fmt"
	"io"

	"github.com/xo/magic/compress/rar/internal/codec"
)

const (
	maxFreq    = 124
	unitSize   = 12
	stateSize  = 6
	intBits    = 7
	periodBits = 7
	binScale   = 1 << (intBits + periodBits)
	numIndexes = 38
	top        = 1 << 24
	bot        = 1 << 15
)

// The limits of a model that a writer starts.
const (
	MinOrder    = 2
	MaxOrder    = 64
	MinMemoryMB = 1
	MaxMemoryMB = 256
)

var (
	expEscape  = [16]uint8{25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2}
	initBinEsc = [8]uint16{0x3cdd, 0x1f3f, 0x59bf, 0x48f3, 0x64a1, 0x5abc, 0x6632, 0x6051}
)

// The sizes of the free lists, and the index of the list for a size.
var (
	indx2units, units2indx = unitTables()
	ns2bsIndx, ns2indx     = statTables()
)

func unitTables() (sizes [numIndexes]uint8, index [128]uint8) {
	k := 0
	for i := range sizes {
		step := 4
		if i < 12 {
			step = i>>2 + 1
		}
		for range step {
			index[k] = uint8(i)
			k++
		}
		sizes[i] = uint8(k)
	}
	return sizes, index
}

func statTables() (bs, see [256]uint8) {
	bs[1] = 2
	for i := 2; i < len(bs); i++ {
		bs[i] = 6
		if i < 11 {
			bs[i] = 4
		}
	}
	see[1], see[2] = 1, 2
	m, k := uint8(3), uint8(1)
	for i := 3; i < len(see); i++ {
		see[i] = m
		if k--; k == 0 {
			m++
			k = m - 2
		}
	}
	return bs, see
}

// The errors of a model.
var (
	errOrder     = corrupt("the order of a PPMd model is not valid")
	errMemory    = corrupt("the memory size of a PPMd model is not valid")
	errNoModel   = corrupt("a PPMd block uses a model that does not exist")
	errRangeCode = corrupt("the range code of a PPMd block is not valid")
	errRange     = corrupt("the range of a PPMd symbol is not valid")
	errSum       = corrupt("the frequency sum of a PPMd context is not valid")
	errEscape    = corrupt("a PPMd escape is not valid")
	errPastRoot  = corrupt("a PPMd symbol escapes past the last context")
)

// corrupt makes the error of one fault.
func corrupt(fault string) error {
	return fmt.Errorf("%w: %s", codec.ErrCorrupt, fault)
}

// see estimates how often a context escapes.
type see struct {
	summ  uint16
	shift uint8
	count uint8
}

// update follows a symbol that was found after an escape. The estimate adapts
// more slowly as it gathers evidence.
func (s *see) update() {
	if s.shift < periodBits {
		if s.count--; s.count == 0 {
			s.summ <<= 1
			s.count = 3 << s.shift
			s.shift++
		}
	}
}

// Model is a PPMd model, and the state of its range decoder. The zero value
// holds no model, and Init starts one.
type Model struct {
	pool

	ready    bool // A model exists that a block can go on with.
	maxOrder uint32
	size     uint32

	text       uint32 // The end of the raw text.
	unitsStart uint32
	loUnit     uint32
	hiUnit     uint32
	glueCount  uint32
	freeList   [numIndexes]uint32

	minContext  uint32
	maxContext  uint32
	foundState  uint32
	orderFall   uint32
	initEsc     uint32
	prevSuccess uint32
	hiBitsFlag  uint32
	runLength   int32
	initRL      int32
	dummySee    see
	see         [25][16]see
	binSumm     [128][64]uint16

	// The range decoder. code is relative to low.
	rng, code, low uint32
}

// New makes a model for a writer. The order is from MinOrder to MaxOrder, and
// the memory from MinMemoryMB to MaxMemoryMB.
func New(order, memoryMB int) (*Model, error) {
	if order < MinOrder || order > MaxOrder {
		return nil, errOrder
	}
	if memoryMB < MinMemoryMB || memoryMB > MaxMemoryMB {
		return nil, errMemory
	}
	m := new(Model)
	m.start(uint32(order), uint32(memoryMB)<<20)
	return m, nil
}

// Clone copies the model and its memory.
func (m *Model) Clone() *Model {
	c := new(Model)
	*c = *m
	c.clone(&m.pool)
	return c
}

// Order gives the order of the model, and whether a block can go on with it.
func (m *Model) Order() (int, bool) {
	return int(m.maxOrder), m.ready
}

// Reset starts the model again, with its order and its memory size, as a block
// that sets the reset bit does. The memory stays for the new model.
func (m *Model) Reset() {
	if m.size != 0 {
		m.start(m.maxOrder, m.size)
	}
}

// Forget drops the model, but keeps its memory for the next one of the same
// size. A block must then start a new model.
func (m *Model) Forget() {
	m.ready = false
}

// start makes an empty model.
func (m *Model) start(order, size uint32) {
	if m.size != size {
		m.pool = pool{}
		m.size = size
	}
	m.maxOrder = order
	m.restart()
	m.ready = true
}

// Init reads the head of a block after its first byte, which has the bit 0x80
// set: the memory size and the escape byte, if first says so, and the first
// bytes of the range code. esc changes only if the block names an escape byte.
func (m *Model) Init(first byte, in io.ByteReader, esc *byte) error {
	reset := first&0x20 != 0
	var maxMB byte
	var err error
	if reset {
		if maxMB, err = in.ReadByte(); err != nil {
			return err //nolint:wrapcheck // the error of the reader, as it is
		}
	}
	if first&0x40 != 0 {
		c, err := in.ReadByte()
		if err != nil {
			return err //nolint:wrapcheck // the error of the reader, as it is
		}
		*esc = c
	}
	m.code, m.low, m.rng = 0, 0, 1<<32-1
	for range 4 {
		c, err := in.ReadByte()
		if err != nil {
			return err //nolint:wrapcheck // the error of the reader, as it is
		}
		m.code = m.code<<8 | uint32(c)
	}
	if m.code == 1<<32-1 {
		return errRangeCode
	}
	if !reset {
		if !m.ready {
			return errNoModel
		}
		return nil
	}
	order := uint32(first&0x1f) + 1
	if order > 16 {
		order = 16 + (order-16)*3
	}
	if order == 1 {
		return errOrder
	}
	m.start(order, (uint32(maxMB)+1)<<20)
	return nil
}

// A context holds the number of its states in 2 bytes, the sum of their
// frequencies in 2 bytes, the reference of the states in 4 bytes and that of
// its suffix in 4 bytes. A context of one state holds it in place of the sum
// and the reference. A state holds its symbol, its frequency, and its
// successor in 4 bytes.

func (m *Model) numStats(c uint32) uint32  { return m.u16(c) }
func (m *Model) summFreq(c uint32) uint32  { return m.u16(c + 2) }
func (m *Model) setSummFreq(c, v uint32)   { m.setU16(c+2, v) }
func (m *Model) stats(c uint32) uint32     { return m.u32(c + 4) }
func (m *Model) setStats(c, v uint32)      { m.setU32(c+4, v) }
func (m *Model) suffix(c uint32) uint32    { return m.u32(c + 8) }
func (m *Model) symbol(s uint32) byte      { return m.u8(s) }
func (m *Model) freq(s uint32) uint32      { return uint32(m.u8(s + 1)) }
func (m *Model) setFreq(s, v uint32)       { m.setU8(s+1, byte(v)) }
func (m *Model) successor(s uint32) uint32 { return m.u32(s + 2) }
func (m *Model) setSuccessor(s, v uint32)  { m.setU32(s+2, v) }
func (m *Model) setState(s uint32, sym byte, freq, next uint32) {
	m.setU16(s, uint32(sym)|(freq&0xff)<<8)
	m.setU32(s+2, next)
}

func (m *Model) swapStates(a, b uint32) {
	x, y := m.u16(a), m.u32(a+2)
	m.copyState(a, b)
	m.setU16(b, x)
	m.setU32(b+2, y)
}

func (m *Model) copyState(to, from uint32) {
	m.setU16(to, m.u16(from))
	m.setU32(to+2, m.u32(from+2))
}

// i2u gives the units of the blocks of a free list, and u2i the list whose
// blocks hold nu units.
func i2u(i int) uint32  { return uint32(indx2units[i]) }
func u2i(nu uint32) int { return int(units2indx[nu-1]) }

func hiBitsFlag3(symbol byte) uint32 { return (uint32(symbol) + 0xc0) >> (8 - 3) & (1 << 3) }
func hiBitsFlag4(symbol byte) uint32 { return (uint32(symbol) + 0xc0) >> (8 - 4) & (1 << 4) }

func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func (m *Model) insertNode(node uint32, i int) {
	m.setU32(node, m.freeList[i])
	m.freeList[i] = node
}

func (m *Model) removeNode(i int) uint32 {
	node := m.freeList[i]
	m.freeList[i] = m.u32(node)
	return node
}

func (m *Model) splitBlock(ptr uint32, oldIndx, newIndx int) {
	nu := i2u(oldIndx) - i2u(newIndx)
	ptr += unitSize * i2u(newIndx)
	i := u2i(nu)
	if i2u(i) != nu {
		i--
		k := i2u(i)
		m.insertNode(ptr+unitSize*k, int(nu-k-1))
	}
	m.insertNode(ptr, i)
}

// glueFreeBlocks joins free blocks that touch, and fills the free lists from
// them. A free node holds a stamp in 2 bytes, 0 if free, its number of units
// in 2 bytes, and the next node in 4 bytes.
func (m *Model) glueFreeBlocks() {
	m.glueCount = 255
	if m.loUnit != m.hiUnit {
		m.needAt(m.loUnit)
		m.setU16(m.loUnit, 1)
	}
	n := uint32(0)
	for i := range numIndexes {
		nu := i2u(i)
		next := m.freeList[i]
		m.freeList[i] = 0
		for next != 0 {
			node := next
			next = m.u32(node)
			m.setU16(node, 0)
			m.setU16(node+2, nu)
			m.setU32(node+4, n)
			n = node
		}
	}
	head := n
	prev := uint32(0) // The link to the current node, or 0 for head.
	for n != 0 {
		node := n
		nu := m.u16(node + 2)
		n = m.u32(node + 4)
		if nu == 0 {
			if prev == 0 {
				head = n
			} else {
				m.setU32(prev, n)
			}
			continue
		}
		prev = node + 4
		for {
			node2 := node + nu*unitSize
			nu += m.u16(node2 + 2)
			if m.u16(node2) != 0 || nu >= 0x10000 {
				break
			}
			m.setU16(node+2, nu)
			m.setU16(node2+2, 0)
		}
	}
	n = head
	for n != 0 {
		node := n
		nu := m.u16(node + 2)
		n = m.u32(node + 4)
		if nu == 0 {
			continue
		}
		for ; nu > 128; nu -= 128 {
			m.insertNode(node, numIndexes-1)
			node += 128 * unitSize
		}
		i := u2i(nu)
		if i2u(i) != nu {
			i--
			k := i2u(i)
			m.insertNode(node+k*unitSize, int(nu-k-1))
		}
		m.insertNode(node, i)
	}
}

// allocUnitsRare gives 0 when the pool is full, which restarts the model.
func (m *Model) allocUnitsRare(indx int) uint32 {
	if m.glueCount == 0 {
		m.glueFreeBlocks()
		if m.freeList[indx] != 0 {
			return m.removeNode(indx)
		}
	}
	for i := indx + 1; i < numIndexes; i++ {
		if m.freeList[i] != 0 {
			block := m.removeNode(i)
			m.splitBlock(block, i, indx)
			return block
		}
	}
	bytes := unitSize * i2u(indx)
	m.glueCount--
	if m.unitsStart-m.text <= bytes {
		return 0
	}
	m.unitsStart -= bytes
	m.needRange(m.unitsStart, m.unitsStart+bytes)
	return m.unitsStart
}

func (m *Model) allocUnits(indx int) uint32 {
	if m.freeList[indx] != 0 {
		return m.removeNode(indx)
	}
	bytes := unitSize * i2u(indx)
	if m.hiUnit-m.loUnit >= bytes {
		at := m.loUnit
		m.loUnit += bytes
		if m.loUnit > m.loEnd {
			m.loEnd = m.needRange(at, m.loUnit)
		}
		return at
	}
	return m.allocUnitsRare(indx)
}

// allocContext gives 0 when the pool is full.
func (m *Model) allocContext() uint32 {
	switch {
	case m.hiUnit != m.loUnit:
		// New contexts take units from the top of the pool, downwards.
		m.hiUnit -= unitSize
		if m.hiUnit < m.hiStart {
			m.hiStart = m.needAt(m.hiUnit)
		}
		return m.hiUnit
	case m.freeList[0] != 0:
		return m.removeNode(0)
	}
	return m.allocUnitsRare(0)
}

// restart empties the model.
func (m *Model) restart() {
	m.freeList = [numIndexes]uint32{}
	// The units end on a multiple of 12, so that none lies across two pieces
	// of the pool.
	pad := (unitSize - m.size%unitSize) % unitSize
	m.text = pad
	m.hiUnit = m.text + m.size
	m.unitsStart = m.hiUnit - m.size/8/unitSize*7*unitSize
	m.loUnit = m.unitsStart
	m.glueCount = 0
	m.orderFall = m.maxOrder
	m.initRL = -int32(min(m.maxOrder, 12)) - 1
	m.runLength = m.initRL
	m.prevSuccess = 0

	m.hiUnit -= unitSize
	mc, s := m.hiUnit, m.loUnit
	m.loUnit += unitSize * 128
	m.textEnd = max(m.textEnd, m.needRange(m.text, m.text+1))
	m.loEnd = max(m.loEnd, m.needRange(s, m.loUnit))
	if start := m.needAt(mc); m.hiStart == 0 || start < m.hiStart {
		m.hiStart = start
	}
	m.maxContext, m.minContext = mc, mc
	m.foundState = s
	m.setU16(mc, 256)
	m.setSummFreq(mc, 257)
	m.setStats(mc, s)
	m.setU32(mc+8, 0)
	for i := range uint32(256) {
		m.setState(s+stateSize*i, byte(i), 1, 0)
	}
	for i := range m.binSumm {
		row := &m.binSumm[i]
		for k, esc := range initBinEsc {
			v := uint16(binScale - uint32(esc)/uint32(i+2))
			for j := k; j < len(row); j += 8 {
				row[j] = v
			}
		}
	}
	for i := range m.see {
		s := see{summ: uint16((5*i + 10) << (periodBits - 4)), shift: periodBits - 4, count: 4}
		for k := range m.see[i] {
			m.see[i][k] = s
		}
	}
	m.dummySee = see{shift: periodBits, count: 64}
}

// findState gives the state of a symbol that the context c, which has more
// than one state, holds.
func (m *Model) findState(c uint32, symbol byte) uint32 {
	stats := m.stats(c)
	if m.symbol(stats) == symbol {
		return stats
	}
	run := m.states(stats, m.numStats(c))
	i := stateSize
	for i < len(run) && run[i] != symbol {
		i += stateSize
	}
	return stats + uint32(i)
}

// createSuccessors gives 0 when the pool is full.
func (m *Model) createSuccessors() uint32 {
	c := m.minContext
	upBranch := m.successor(m.foundState)
	foundSymbol := m.symbol(m.foundState)
	var ps [MaxOrder]uint32
	n := 0
	if m.orderFall != 0 {
		ps[0] = m.foundState
		n = 1
	}
	for {
		suffix := m.suffix(c)
		if suffix == 0 {
			break
		}
		c = suffix
		s := c + 2
		if m.numStats(c) != 1 {
			s = m.findState(c, foundSymbol)
		}
		if next := m.successor(s); next != upBranch {
			c = next
			break
		}
		ps[n] = s
		n++
	}
	if n == 0 {
		return c
	}
	newSymbol := m.u8(upBranch)
	upBranch++
	var newFreq uint32
	if m.numStats(c) == 1 {
		newFreq = m.freq(c + 2)
	} else {
		cf := m.freq(m.findState(c, newSymbol)) - 1
		s0 := m.summFreq(c) - m.numStats(c) - cf
		if 2*cf <= s0 {
			newFreq = 1 + b2u(5*cf > s0)
		} else {
			newFreq = 1 + (2*cf+s0-1)/(2*s0) + 1
		}
	}
	for n > 0 {
		c1 := m.allocContext()
		if c1 == 0 {
			return 0
		}
		m.setU16(c1, 1)
		m.setState(c1+2, newSymbol, newFreq, upBranch)
		m.setU32(c1+8, c)
		n--
		m.setSuccessor(ps[n], c1)
		c = c1
	}
	return c
}

func (m *Model) updateModel() {
	fs := m.foundState
	fsSymbol, fsFreq := m.symbol(fs), m.freq(fs)
	if fsFreq < maxFreq/4 {
		if c := m.suffix(m.minContext); c != 0 {
			m.updateSuffix(c, fsSymbol)
		}
	}

	if m.orderFall == 0 {
		c := m.createSuccessors()
		if c == 0 {
			m.restart()
			return
		}
		m.minContext, m.maxContext = c, c
		m.setSuccessor(m.foundState, c)
		return
	}

	m.setU8(m.text, fsSymbol)
	m.text++
	if m.text >= m.textEnd {
		m.textEnd = m.needRange(m.text, m.text+1)
	}
	if m.text >= m.unitsStart {
		m.restart()
		return
	}
	maxSuccessor := m.text
	minSuccessor := m.successor(fs)
	if minSuccessor != 0 {
		if minSuccessor <= maxSuccessor {
			if minSuccessor = m.createSuccessors(); minSuccessor == 0 {
				m.restart()
				return
			}
		}
		if m.orderFall--; m.orderFall == 0 {
			maxSuccessor = minSuccessor
			m.text -= b2u(m.maxContext != m.minContext)
		}
	} else {
		m.setSuccessor(fs, maxSuccessor)
		minSuccessor = m.minContext
	}

	mc, c := m.minContext, m.maxContext
	m.minContext, m.maxContext = minSuccessor, minSuccessor
	if c == mc {
		return
	}
	ns := m.numStats(mc)
	fsFreq = m.freq(m.foundState)
	s0 := m.summFreq(mc) - ns - (fsFreq - 1)
	for c != mc {
		ns1 := m.numStats(c)
		var sum, stats uint32
		if ns1 != 1 {
			stats = m.stats(c)
			if ns1&1 == 0 {
				oldNU := ns1 >> 1
				if i := u2i(oldNU); i != u2i(oldNU+1) {
					ptr := m.allocUnits(i + 1)
					if ptr == 0 {
						m.restart()
						return
					}
					m.copyUnits(ptr, stats, oldNU)
					m.insertNode(stats, i)
					m.setStats(c, ptr)
					stats = ptr
				}
			}
			sum = m.summFreq(c)
			sum += b2u(2*ns1 < ns) + 2*(b2u(4*ns1 <= ns)&b2u(sum <= 8*ns1))
		} else {
			stats = m.allocUnits(0)
			if stats == 0 {
				m.restart()
				return
			}
			freq := m.freq(c + 2)
			m.copyState(stats, c+2)
			m.setStats(c, stats)
			if freq < maxFreq/4-1 {
				freq <<= 1
			} else {
				freq = maxFreq - 4
			}
			m.setFreq(stats, freq)
			sum = freq + m.initEsc + b2u(ns > 3)
		}
		cf := 2 * (sum + 6) * fsFreq
		sf := s0 + sum
		if cf < 6*sf {
			cf = 1 + b2u(cf > sf) + b2u(cf >= 4*sf)
			sum += 3
		} else {
			cf = 4 + b2u(cf >= 9*sf) + b2u(cf >= 12*sf) + b2u(cf >= 15*sf)
			sum += cf
		}
		m.setState(stats+ns1*stateSize, fsSymbol, cf, maxSuccessor)
		m.setU16(c, ns1+1)
		m.setSummFreq(c, sum)
		c = m.suffix(c)
	}
}

// updateSuffix counts a symbol in the context c too, the suffix of the one
// that it was found in.
func (m *Model) updateSuffix(c uint32, symbol byte) {
	if m.numStats(c) == 1 {
		if freq := m.freq(c + 2); freq < 32 {
			m.setFreq(c+2, freq+1)
		}
		return
	}
	s := m.findState(c, symbol)
	freq := m.freq(s)
	if s != m.stats(c) && freq >= m.freq(s-stateSize) {
		m.swapStates(s, s-stateSize)
		s -= stateSize
	}
	if freq < maxFreq-9 {
		m.setFreq(s, freq+2)
		m.setSummFreq(c, m.summFreq(c)+2)
	}
}

// rescale halves the frequencies of a context, and drops the states that
// reach zero.
func (m *Model) rescale() {
	mc := m.minContext
	stats := m.stats(mc)
	if s := m.foundState; s != stats {
		x, y := m.u16(s), m.u32(s+2)
		for ; s != stats; s -= stateSize {
			m.copyState(s, s-stateSize)
		}
		m.setU16(stats, x)
		m.setU32(stats+2, y)
	}
	s := stats
	sumFreq := m.freq(s)
	escFreq := m.summFreq(mc) - sumFreq
	adder := b2u(m.orderFall != 0)
	sumFreq = (sumFreq + 4 + adder) >> 1
	m.setFreq(s, sumFreq)
	for i := m.numStats(mc) - 1; i > 0; i-- {
		s += stateSize
		freq := m.freq(s)
		escFreq -= freq
		freq = (freq + adder) >> 1
		sumFreq += freq
		m.setFreq(s, freq)
		if freq > m.freq(s-stateSize) {
			x, y := m.u16(s), m.u32(s+2)
			s1 := s
			for {
				m.copyState(s1, s1-stateSize)
				s1 -= stateSize
				if s1 == stats || freq <= m.freq(s1-stateSize) {
					break
				}
			}
			m.setU16(s1, x)
			m.setU32(s1+2, y)
		}
	}
	if m.freq(s) == 0 {
		removed := uint32(0)
		for m.freq(s) == 0 {
			removed++
			s -= stateSize
		}
		escFreq += removed
		old := m.numStats(mc)
		left := old - removed
		m.setU16(mc, left)
		n0 := (old + 1) >> 1
		if left == 1 {
			freq := m.freq(stats)
			for {
				escFreq >>= 1
				freq = (freq + 1) >> 1
				if escFreq <= 1 {
					break
				}
			}
			m.copyState(mc+2, stats)
			m.setFreq(mc+2, freq)
			m.foundState = mc + 2
			m.insertNode(stats, u2i(n0))
			return
		}
		n1 := (left + 1) >> 1
		if i0, i1 := u2i(n0), u2i(n1); i0 != i1 {
			if m.freeList[i1] != 0 {
				ptr := m.removeNode(i1)
				m.setStats(mc, ptr)
				m.copyUnits(ptr, stats, n1)
				m.insertNode(stats, i0)
			} else {
				m.splitBlock(stats, i0, i1)
			}
		}
	}
	m.setSummFreq(mc, sumFreq+escFreq-escFreq>>1)
	m.foundState = m.stats(mc)
}

// makeEscFreq estimates how often the context escapes, once numMasked of its
// states are known not to hold the symbol.
func (m *Model) makeEscFreq(numMasked, numStats uint32) (*see, uint32) {
	if numStats == 256 {
		return &m.dummySee, 1
	}
	mc := m.minContext
	nonMasked := numStats - numMasked
	col := b2u(nonMasked < m.numStats(m.suffix(mc))-numStats) +
		2*b2u(m.summFreq(mc) < 11*numStats) +
		4*b2u(numMasked > nonMasked) +
		m.hiBitsFlag
	s := &m.see[ns2indx[nonMasked-1]][col]
	r := s.summ >> s.shift
	s.summ -= r
	return s, max(uint32(r), 1)
}

func (m *Model) nextContext() {
	c := m.successor(m.foundState)
	if m.orderFall == 0 && c > m.text {
		m.minContext, m.maxContext = c, c
		return
	}
	m.updateModel()
}

// update1 follows a symbol that a state after the first one held.
func (m *Model) update1(s uint32) {
	freq := m.freq(s) + 4
	mc := m.minContext
	m.setSummFreq(mc, m.summFreq(mc)+4)
	m.setFreq(s, freq)
	if freq > m.freq(s-stateSize) {
		m.swapStates(s, s-stateSize)
		s -= stateSize
		m.foundState = s
		if freq > maxFreq {
			m.rescale()
		}
	} else {
		m.foundState = s
	}
	m.nextContext()
}

// update0 follows a symbol that the first state held.
func (m *Model) update0(s, freq, summFreq uint32) {
	m.foundState = s
	m.prevSuccess = b2u(2*freq > summFreq)
	m.runLength += int32(m.prevSuccess)
	m.setSummFreq(m.minContext, summFreq+4)
	m.setFreq(s, freq+4)
	if freq+4 > maxFreq {
		m.rescale()
	}
	m.nextContext()
}

// binProb gives the probability of the only state of a context. It also keeps
// the high bit of the symbol before, for the escapes that follow.
func (m *Model) binProb(mc uint32) *uint16 {
	s := mc + 2
	m.hiBitsFlag = hiBitsFlag3(m.symbol(m.foundState))
	col := m.prevSuccess +
		uint32(m.runLength>>26)&0x20 +
		uint32(ns2bsIndx[m.numStats(m.suffix(mc))-1]) +
		hiBitsFlag4(m.symbol(s)) +
		m.hiBitsFlag
	return &m.binSumm[m.freq(s)-1][col]
}

// updateBin follows a symbol that the only state held.
func (m *Model) updateBin(s uint32) {
	freq := m.freq(s)
	m.foundState = s
	m.prevSuccess = 1
	m.runLength++
	m.setFreq(s, freq+b2u(freq < 128))
	m.nextContext()
}

// update2 follows a symbol that was found after an escape.
func (m *Model) update2(s uint32) {
	m.foundState = s
	freq := m.freq(s) + 4
	m.runLength = m.initRL
	mc := m.minContext
	m.setSummFreq(mc, m.summFreq(mc)+4)
	m.setFreq(s, freq)
	if freq > maxFreq {
		m.rescale()
	}
	m.updateModel()
}

// normalize reads bytes until the range is wide enough.
func (m *Model) normalize(in io.ByteReader) error {
	if m.low^(m.low+m.rng) >= top && m.rng >= bot {
		return nil
	}
	return m.refill(in)
}

func (m *Model) refill(in io.ByteReader) error {
	for {
		if m.low^(m.low+m.rng) >= top {
			if m.rng >= bot {
				return nil
			}
			m.rng = -m.low & (bot - 1)
		}
		c, err := in.ReadByte()
		if err != nil {
			return err //nolint:wrapcheck // the error of the reader, as it is
		}
		m.code = m.code<<8 | uint32(c)
		m.rng <<= 8
		m.low <<= 8
	}
}

// take narrows the range to a part of it.
func (m *Model) take(start, size uint32) {
	start *= m.rng
	m.low += start
	m.code -= start
	m.rng *= size
}

// Decode reads the next symbol. The error of in passes through, and every
// other error wraps codec.ErrCorrupt.
//
// After an error the model is gone, and a block must start a new one: a symbol
// that fails in an escape leaves a state that only that call can go on with.
func (m *Model) Decode(in io.ByteReader) (byte, error) {
	if !m.ready {
		return 0, errNoModel
	}
	symbol, err := m.decode(in)
	if err != nil {
		m.ready = false
	}
	return symbol, err
}

func (m *Model) decode(in io.ByteReader) (byte, error) {
	mc := m.minContext
	numStats := m.numStats(mc)
	if numStats == 1 {
		s := mc + 2
		cell := m.binProb(mc)
		prob := uint32(*cell)
		size0 := (m.rng >> 14) * prob
		prob -= (prob + 1<<(periodBits-2)) >> periodBits
		if m.code < size0 {
			*cell = uint16(prob + 1<<intBits)
			m.rng = size0
			if err := m.normalize(in); err != nil {
				return 0, err
			}
			symbol := m.symbol(s)
			m.updateBin(s)
			return symbol, nil
		}
		*cell = uint16(prob)
		m.initEsc = uint32(expEscape[prob>>10&15])
		m.low += size0
		m.code -= size0
		m.rng = m.rng&^(binScale-1) - size0
		m.prevSuccess = 0
		return m.decodeEscaped(in, mc)
	}

	stats, summFreq := m.stats(mc), m.summFreq(mc)
	if summFreq > m.rng {
		return 0, errRange
	}
	m.rng /= summFreq
	count := m.code / m.rng
	freq := m.freq(stats)
	// The comparisons are signed, as in rars, which matters only for a code
	// that is past the range.
	left := int32(count - freq)
	if left < 0 {
		m.take(0, freq)
		if err := m.normalize(in); err != nil {
			return 0, err
		}
		symbol := m.symbol(stats)
		m.update0(stats, freq, summFreq)
		return symbol, nil
	}
	m.prevSuccess = 0
	sum := freq
	run := m.states(stats, numStats)
	for i := stateSize; i+1 < len(run); i += stateSize {
		freq := uint32(run[i+1])
		if left -= int32(freq); left < 0 {
			m.take(sum, freq)
			if err := m.normalize(in); err != nil {
				return 0, err
			}
			symbol := run[i]
			m.update1(stats + uint32(i))
			return symbol, nil
		}
		sum += freq
	}
	if count >= summFreq {
		return 0, errSum
	}
	m.take(sum, summFreq-sum)
	m.hiBitsFlag = hiBitsFlag3(m.symbol(m.foundState))
	return m.decodeEscaped(in, mc)
}

// hide marks the symbols of a context in a mask, where 0xff hides a symbol.
func (m *Model) hide(mask *[256]byte, c uint32) {
	n := m.numStats(c)
	if n == 1 {
		mask[m.symbol(c+2)] = 0xff
		return
	}
	run := m.states(m.stats(c), n)
	for i := 0; i < len(run); i += stateSize {
		mask[run[i]] = 0xff
	}
}

// escape goes to the next context that holds more states than the current one,
// and gives false if there is none.
func (m *Model) escape() bool {
	mc := m.minContext
	numMasked := m.numStats(mc)
	for {
		m.orderFall++
		if mc = m.suffix(mc); mc == 0 {
			return false
		}
		if m.numStats(mc) != numMasked {
			m.minContext = mc
			return true
		}
	}
}

// decodeEscaped reads a symbol that the context mc does not hold.
func (m *Model) decodeEscaped(in io.ByteReader, mc uint32) (byte, error) {
	var mask [256]byte
	for {
		m.hide(&mask, mc)
		if err := m.normalize(in); err != nil {
			return 0, err
		}
		numMasked := m.numStats(mc)
		if !m.escape() {
			return 0, errPastRoot
		}
		mc = m.minContext
		numStats := m.numStats(mc)
		stats := m.stats(mc)
		run := m.states(stats, numStats)
		hiCnt := uint32(0)
		for i := 0; i+1 < len(run); i += stateSize {
			hiCnt += uint32(run[i+1] &^ mask[run[i]])
		}
		see, escFreq := m.makeEscFreq(numMasked, numStats)
		freqSum := escFreq + hiCnt
		if freqSum > m.rng {
			return 0, errRange
		}
		m.rng /= freqSum
		count := m.code / m.rng
		if count < hiCnt {
			sum := uint32(0)
			for i := 0; i+1 < len(run); i += stateSize {
				freq := uint32(run[i+1] &^ mask[run[i]])
				if count >= sum+freq {
					sum += freq
					continue
				}
				m.take(sum, freq)
				if err := m.normalize(in); err != nil {
					return 0, err
				}
				see.update()
				symbol := run[i]
				m.update2(stats + uint32(i))
				return symbol, nil
			}
		}
		if count >= freqSum {
			return 0, errEscape
		}
		m.take(hiCnt, freqSum-hiCnt)
		see.summ += uint16(freqSum)
	}
}
