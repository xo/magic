// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the encoder of src/codec/ppmd.rs of the crate rars, at
// the commit that docs/upstream/upstreams.tsv names (D74).

package ppmd

import "github.com/xo/magic/compress/rar/internal/match"

// Encoder writes one PPMd block of RAR 2.9: bytes, and the escape commands
// that a reader knows. It does not write the head of the block, which holds
// the order, the memory size and the escape byte.
type Encoder struct {
	model *Model
	esc   byte

	low, rng uint32
	out      []byte

	// The last answer of SpentBits, and the state that it was for. A writer
	// asks before and after each token.
	spent      float64
	spentLen   int
	spentRange uint32
}

// NewEncoder starts a block with a new model.
func NewEncoder(order int, esc byte, memoryMB int) (*Encoder, error) {
	m, err := New(order, memoryMB)
	if err != nil {
		return nil, err
	}
	return ContinueEncoder(m, esc), nil
}

// ContinueEncoder starts a block that goes on with the model of an earlier
// one. The head of such a block has no reset bit. The encoder owns m from now
// on.
func ContinueEncoder(m *Model, esc byte) *Encoder {
	return &Encoder{model: m, esc: esc, rng: 1<<32 - 1, spentLen: -1}
}

// Clone copies the encoder, its model and its output.
func (e *Encoder) Clone() *Encoder {
	c := new(Encoder)
	*c = *e
	c.model = e.model.Clone()
	c.out = append([]byte(nil), e.out...)
	return c
}

// EncodeLiteral writes one byte of the member. The escape byte becomes a
// command.
func (e *Encoder) EncodeLiteral(c byte) error {
	if err := e.EncodeSymbol(c); err != nil {
		return err
	}
	if c == e.esc {
		return e.EncodeSymbol(1)
	}
	return nil
}

// EncodeRepeatOffsetOne writes a match at the distance 1. The length is from 4
// to 259.
func (e *Encoder) EncodeRepeatOffsetOne(length int) error {
	if length < 4 || length > 259 {
		return corrupt("the length of a PPMd repeat is not valid")
	}
	return e.command(5, byte(length-4))
}

// EncodeMatch writes a match. The distance is from 2 to 0x1000001, and the
// length from 32 to 287.
func (e *Encoder) EncodeMatch(distance, length int) error {
	if distance < 2 || distance > 0x1000001 || length < 32 || length > 287 {
		return corrupt("a PPMd match is not valid")
	}
	d := distance - 2
	return e.command(4, byte(d>>16), byte(d>>8), byte(d), byte(length-32))
}

// EncodeFilter writes the record of a filter of the RARVM.
func (e *Encoder) EncodeFilter(record []byte) error {
	return e.command(3, record...)
}

// TakeOutput gives the bytes that were written since the last call. The
// encoder never changes them. SpentBits counts from the bytes that remain, as
// in rars.
func (e *Encoder) TakeOutput() []byte {
	out := e.out
	e.out = nil
	return out
}

// Finish ends the block and the member. It gives the rest of the output, and
// the model, which ContinueEncoder can take for the next member. The encoder
// must not be used after it.
func (e *Encoder) Finish() ([]byte, *Model, error) {
	return e.finish(2)
}

// FinishBlock ends the block, and another block of the same member follows.
func (e *Encoder) FinishBlock() ([]byte, *Model, error) {
	return e.finish(0)
}

func (e *Encoder) finish(command byte) ([]byte, *Model, error) {
	if err := e.command(command); err != nil {
		return nil, nil, err
	}
	for range 4 {
		e.out = append(e.out, byte(e.low>>24))
		e.low <<= 8
	}
	return e.TakeOutput(), e.model, nil
}

// SpentBits gives the cost of what was written, with a fraction of a bit. The
// range shrinks with each symbol, and grows by 8 bits for each byte, so the
// difference of two answers is the cost of what was written between them.
func (e *Encoder) SpentBits() float64 {
	if len(e.out) == e.spentLen && e.rng == e.spentRange {
		return e.spent
	}
	e.spentLen, e.spentRange = len(e.out), e.rng
	e.spent = 8*float64(len(e.out)) - match.Log2(float64(max(e.rng, 1)))
	return e.spent
}

func (e *Encoder) command(command byte, params ...byte) error {
	if err := e.EncodeSymbol(e.esc); err != nil {
		return err
	}
	if err := e.EncodeSymbol(command); err != nil {
		return err
	}
	for _, c := range params {
		if err := e.EncodeSymbol(c); err != nil {
			return err
		}
	}
	return nil
}

// take narrows the range to a part of total.
func (e *Encoder) take(start, size, total uint32) {
	e.rng /= total
	e.low += start * e.rng
	e.rng *= size
}

func (e *Encoder) normalize() {
	for {
		if e.low^(e.low+e.rng) >= top {
			if e.rng >= bot {
				return
			}
			e.rng = -e.low & (bot - 1)
		}
		e.out = append(e.out, byte(e.low>>24))
		e.rng <<= 8
		e.low <<= 8
	}
}

// EncodeSymbol writes one symbol of the model, with no regard to the escape
// byte.
func (e *Encoder) EncodeSymbol(symbol byte) error {
	m := e.model
	mc := m.minContext
	numStats := m.numStats(mc)
	if numStats == 1 {
		s := mc + 2
		cell := m.binProb(mc)
		prob := uint32(*cell)
		size0 := (e.rng >> 14) * prob
		prob -= (prob + 1<<(periodBits-2)) >> periodBits
		if m.symbol(s) == symbol {
			*cell = uint16(prob + 1<<intBits)
			e.rng = size0
			e.normalize()
			m.updateBin(s)
			return nil
		}
		*cell = uint16(prob)
		m.initEsc = uint32(expEscape[prob>>10&15])
		e.low += size0
		e.rng = e.rng&^(binScale-1) - size0
		m.prevSuccess = 0
		return e.encodeEscaped(symbol, mc)
	}

	stats, summFreq := m.stats(mc), m.summFreq(mc)
	run := m.states(stats, numStats)
	start := uint32(0)
	for i := 0; i+1 < len(run); i += stateSize {
		freq := uint32(run[i+1])
		if run[i] != symbol {
			start += freq
			continue
		}
		e.take(start, freq, summFreq)
		e.normalize()
		if i == 0 {
			m.update0(stats, freq, summFreq)
			return nil
		}
		m.prevSuccess = 0
		m.update1(stats + uint32(i))
		return nil
	}
	if start >= summFreq {
		return errSum
	}
	m.prevSuccess = 0
	e.take(start, summFreq-start, summFreq)
	m.hiBitsFlag = hiBitsFlag3(m.symbol(m.foundState))
	return e.encodeEscaped(symbol, mc)
}

// encodeEscaped writes a symbol that the context mc does not hold.
func (e *Encoder) encodeEscaped(symbol byte, mc uint32) error {
	m := e.model
	var mask [256]byte
	for {
		m.hide(&mask, mc)
		e.normalize()
		numMasked := m.numStats(mc)
		if !m.escape() {
			return errPastRoot
		}
		mc = m.minContext
		numStats := m.numStats(mc)
		stats := m.stats(mc)
		run := m.states(stats, numStats)
		// The symbol is not hidden, because every context that is passed does
		// not hold it.
		hiCnt, start, found := uint32(0), uint32(0), -1
		for i := 0; i+1 < len(run); i += stateSize {
			if run[i] == symbol {
				start, found = hiCnt, i
			}
			hiCnt += uint32(run[i+1] &^ mask[run[i]])
		}
		see, escFreq := m.makeEscFreq(numMasked, numStats)
		freqSum := escFreq + hiCnt
		if found >= 0 {
			e.take(start, uint32(run[found+1]), freqSum)
			e.normalize()
			see.update()
			m.update2(stats + uint32(found))
			return nil
		}
		e.take(hiCnt, freqSum-hiCnt, freqSum)
		see.summ += uint16(freqSum)
	}
}
