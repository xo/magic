// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This package translates the decoders of RAR 1.3 to 4.x in src/codec of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes them: rars pushes the output of a member to a writer, and the
// decoders here are read from. This file also holds decode_verified and
// end_member of src/rar15_40/extract.rs.

// Package unpack holds the decoders of RAR archives before RAR 5: Decoder15
// for RAR 1.3 to 1.5, Decoder20 for RAR 2.0, and Decoder29 for RAR 2.9 to 4.x.
//
// The declared size of a member can be wrong. A stream of RAR 1.3 to 2.0 has no
// end marker, and the bits that pad its last byte can decode as more of the
// member. So such a member has several places where it may end, and only its
// checksum can choose. The decoder holds back the bytes after the first of
// them, and asks Params.Fits.
package unpack

import (
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"

	"github.com/xo/magic/compress/rar/internal/codec"
)

// UnknownSize is the size of a member that does not declare it. The member
// then ends with its stream.
const UnknownSize = math.MaxInt64

// ErrEndedEarly reports a stream that ends before the declared size of its
// member, and whose bytes do not fit the checksum.
var ErrEndedEarly = fmt.Errorf("%w: the member ends before its declared size", codec.ErrTruncated)

// ErrVMProgram reports a member with a filter that is not one of the standard
// ones, which Params.VM did not allow.
var ErrVMProgram = errors.New("a filter program is not a standard one")

// corrupt makes the error of one fault.
func corrupt(fault string) error {
	return fmt.Errorf("%w: %s", codec.ErrCorrupt, fault)
}

// isInvalid tells whether the data is at fault, and does not only end too
// soon.
func isInvalid(err error) bool {
	return errors.Is(err, codec.ErrCorrupt) && !errors.Is(err, codec.ErrTruncated)
}

// Params describes the compressed data of one member.
type Params struct {
	// Size is the size that the member declares, or UnknownSize.
	Size int64
	// Solid tells that the member goes on with the state that the member before
	// it left. A new decoder takes a solid member as if it were not.
	Solid bool
	// Encrypted tells that the packed data was encrypted, so that up to a
	// cipher block of padding can follow the stream. Only Decoder20 reads it.
	Encrypted bool
	// Fits tells whether n bytes whose CRC-32 is crc are the whole member. The
	// decoder calls it when the stream ends, so it can use a checksum that the
	// archive gives only then. It is nil for RAR 1.3 and 1.4, whose checksum
	// is too weak to choose an end. See also Decoder15.RunOn.
	Fits func(crc uint32, n int64) bool
	// VM is the budget for the filter programs that are not standard ones. If
	// it is nil, a member with such a program fails with ErrVMProgram. Only
	// Decoder29 reads it.
	VM *VMBudget
}

// engine is what the reading of a member needs from a decoder.
type engine interface {
	// next decodes the next bytes into ready. It gives io.EOF when the member
	// reached its declared size, errEarly if its stream ended before that, and
	// any other error if the member failed. The bytes in ready come first.
	next() error
	// ends gives the number of places where the member may end, before the end
	// of all that decoded.
	ends() int
	// held gives the bytes that are held back, up to an end, or all of them
	// for allBytes.
	held(end int) [2][]byte
	// endAt goes back to an end, or keeps all that decoded for allBytes.
	endAt(end int)
	// guess gives the best end if the checksum fits none.
	guess() int
	// runOn decodes the rest of the packed data of a member that does not fit,
	// for the next solid member. crc and n describe the member.
	runOn(crc uint32, n int64, fits func(uint32, int64) bool)
}

// allBytes stands for the end after all that decoded.
const allBytes = -1

// errEarly is the error of an engine whose stream ended early.
var errEarly = errors.New("the stream ended early")

// member is the state of the reading of one member, which the decoders share.
type member struct {
	fits  func(uint32, int64) bool
	ready [2][]byte
	tail  []byte // The last bytes of the member.
	crc   uint32
	n     int64
	early bool
	err   error // The end of the member, after the bytes of ready.
}

// reset starts a member.
func (m *member) reset(fits func(uint32, int64) bool) {
	*m = member{fits: fits, tail: m.tail[:0]}
}

// CRC32 gives the CRC-32 of the bytes that the member decoded to. It holds
// when Read gave its error.
func (m *member) CRC32() uint32 {
	return m.crc
}

// Written gives the number of bytes that the member decoded to. It holds when
// Read gave its error.
func (m *member) Written() int64 {
	return m.n
}

// EndedEarly tells whether the stream of the member ended before its declared
// size. If Read gave io.EOF, the bytes fit the checksum, and only the size is
// wrong.
func (m *member) EndedEarly() bool {
	return m.early
}

func (m *member) read(e engine, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		for i := range m.ready {
			if r := m.ready[i]; len(r) > 0 {
				n := copy(p, r)
				m.ready[i] = r[n:]
				return n, nil
			}
		}
		if m.err != nil {
			return 0, m.err
		}
		m.ready = [2][]byte{}
		err := e.next()
		m.crc, m.n = m.sum(m.ready)
		if err != nil {
			m.finish(e, err)
		}
	}
}

// sum gives the CRC-32 and the size of the member with more bytes.
func (m *member) sum(more [2][]byte) (uint32, int64) {
	crc, n := m.crc, m.n
	for _, b := range more {
		crc = crc32.Update(crc, crc32.IEEETable, b)
		n += int64(len(b))
	}
	return crc, n
}

// finish ends a member. It chooses where, and hands on the bytes that were
// held back up to there.
func (m *member) finish(e engine, err error) {
	m.err = err
	if !errors.Is(err, io.EOF) && !errors.Is(err, errEarly) {
		return
	}
	m.early = errors.Is(err, errEarly)
	end, ok := allBytes, false
	if m.fits != nil {
		ok = m.fits(m.sum(e.held(allBytes)))
		if m.early || !ok {
			for i := range e.ends() {
				if m.fits(m.sum(e.held(i))) {
					// The bytes after this end are padding, so the size was too
					// large even if the stream reached it.
					end, ok, m.early = i, true, true
					break
				}
			}
		}
	}
	if m.early && !ok {
		end = e.guess()
	}
	held := e.held(end)
	m.crc, m.n = m.sum(held)
	// The decoder can write to these bytes when it goes back to the end.
	m.tail = m.tail[:0]
	for _, b := range [...][]byte{m.ready[0], m.ready[1], held[0], held[1]} {
		m.tail = append(m.tail, b...)
	}
	m.ready = [2][]byte{m.tail}
	e.endAt(end)
	m.err = io.EOF
	switch {
	case m.early && !ok:
		m.err = ErrEndedEarly
	case !ok && m.fits != nil:
		// The member reached its declared size and is still wrong. A solid
		// member after it starts where its packed data ends, which may be
		// further on, if the size is what is wrong.
		e.runOn(m.crc, m.n, m.fits)
	}
}

// Read gives the bytes of the member, and then an error that stays. The error
// is io.EOF if the stream reached the declared size, and also if it ended
// before that and Params.Fits took the bytes. It is ErrEndedEarly if the
// stream ended before that and nothing fits.
//
// After io.EOF, only the checksum tells whether the member is right.
func (d *Decoder15) Read(p []byte) (int, error) { return d.read(d, p) }

// Read gives the bytes of the member, as Decoder15.Read does.
func (d *Decoder20) Read(p []byte) (int, error) { return d.read(d, p) }

// Read gives the bytes of the member, as Decoder15.Read does. A filter can
// give a member another number of bytes than it declares.
func (d *Decoder29) Read(p []byte) (int, error) { return d.read(d, p) }
