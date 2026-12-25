// Copyright 2023 Rafal Michalski, for delharc, and Copyright Mike Krüger, for
// unarc-rs. Under the MIT license, in LICENSE.
//
// This file and tree.go translate src/decode/lhv2.rs, src/statictree.rs and
// src/bitstream.rs of delharc 0.6.1, commit 969e19d9, and
// src/arj/decode_fastest.rs of unarc-rs, commit 02e19cc3. The port differs
// from them in these places:
//
//   - It checks every match against the bytes decoded before it. delharc
//     copies zeros from before the start.
//   - A match that ends after the last byte of the file is an error. delharc
//     copies the part that fits.
//   - A match that starts more than 26624 bytes back, the window of ARJ, is an
//     error, as in 7z. delharc has a window of 65536 bytes.
//   - A code for a length above 18, and an offset of more than 16 bits, are
//     errors. ARJ writes none.

// Package arj decodes the data of a file in an ARJ archive. It reads the
// methods 1 to 4 of ARJ. Method 0 stores the data as it is, and needs no
// decoder.
//
// Methods 1 to 3 are LZ77 with Huffman codes, as the method lh6 of LHA. They
// differ only in how well the encoder searches. Method 4 is LZ77 with fixed
// codes.
//
// The package does not register with compress, because libmagic does not
// decode ARJ.
package arj

import (
	"errors"
	"fmt"
	"io"
)

// ErrCorrupt is the error of data that is not valid.
var ErrCorrupt = errors.New("arj: corrupt data")

// ErrMethod is the error of NewReader for a method that is not 1 to 4.
var ErrMethod = errors.New("arj: unsupported method")

// The sizes of the format.
const (
	windowSize  = 1 << 15
	windowMask  = windowSize - 1
	maxOffset   = 26624 // the bytes that a match can reach back
	minMatch    = 3
	numCommands = 510 // 256 bytes and the lengths 3 to 256
	numLengths  = 19  // the codes for the lengths of the command codes
	numOffsets  = 17  // the codes for the count of bits of an offset
	maxCodeLen  = 16
	fastest     = 4 // the method with fixed codes
)

// Reader decodes the data of one file. It implements io.Reader.
type Reader struct {
	bits   bitReader
	method int
	left   int64 // the bytes of the file that are not decoded yet
	err    error

	window [windowSize]byte
	pos    int // the bytes decoded, and the place in the window
	from   int // the place in the window that a match copies from
	copies int // the bytes that a match still copies

	commandsLeft int // the commands left in the block
	commands     tree
	offsets      tree
}

// NewReader returns a Reader that decodes size bytes from r, which ARJ packed
// with method. The method is 1 to 4. A Reader takes no memory for size, so
// size can come from a header that is not trusted. The caller must limit how
// much it reads, because a few bytes can give many.
func NewReader(r io.ByteReader, method int, size int64) (*Reader, error) {
	if method < 1 || method > fastest {
		return nil, fmt.Errorf("%w: %d", ErrMethod, method)
	}
	return &Reader{bits: bitReader{r: r}, method: method, left: max(size, 0)}, nil
}

// Read implements io.Reader. It gives io.EOF after the last byte of the
// file. When the data is not valid or ends too early, it gives the bytes
// before the fault first, and then an error that wraps ErrCorrupt or
// io.ErrUnexpectedEOF.
func (r *Reader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) && r.err == nil {
		switch {
		case r.left == 0:
			r.err = io.EOF
		case r.copies > 0:
			p[n] = r.put(r.window[r.from&windowMask])
			r.from++
			r.copies--
			n++
		default:
			b, literal, err := r.next()
			if err != nil {
				r.err = err
				break
			}
			if literal {
				p[n] = r.put(b)
				n++
			}
		}
	}
	if n > 0 || len(p) == 0 {
		return n, nil
	}
	return 0, r.err
}

// put adds b to the window.
func (r *Reader) put(b byte) byte {
	r.window[r.pos&windowMask] = b
	r.pos++
	r.left--
	return b
}

// match starts a match of count bytes from dist+1 bytes back. It fails when
// the match starts before the file or the window, or ends after the file.
func (r *Reader) match(count, dist int) error {
	switch {
	case dist >= min(r.pos, maxOffset):
		return fmt.Errorf("%w: a match at byte %d starts %d bytes back", ErrCorrupt, r.pos, dist+1)
	case int64(count) > r.left:
		return fmt.Errorf("%w: a match of %d bytes at byte %d, with %d bytes left", ErrCorrupt, count, r.pos, r.left)
	}
	r.copies, r.from = count, r.pos-dist-1
	return nil
}

// next reads the next command: a byte, or a match, which it starts.
func (r *Reader) next() (byte, bool, error) {
	if r.method == fastest {
		return r.nextFastest()
	}
	for r.commandsLeft == 0 {
		if err := r.block(); err != nil {
			return 0, false, err
		}
	}
	r.commandsLeft--
	c, err := r.commands.read(&r.bits)
	if err != nil {
		return 0, false, err
	}
	if c < 256 {
		return byte(c), true, nil
	}
	n, err := r.offsets.read(&r.bits)
	if err != nil {
		return 0, false, err
	}
	if n >= numOffsets {
		return 0, false, fmt.Errorf("%w: an offset of %d bits", ErrCorrupt, n)
	}
	dist := n
	if n > 1 {
		low, err := r.bits.read(n - 1)
		if err != nil {
			return 0, false, err
		}
		dist = 1<<(n-1) | low
	}
	return 0, false, r.match(c-256+minMatch, dist)
}

// nextFastest is next for method 4, as decode_fastest.
func (r *Reader) nextFastest() (byte, bool, error) {
	n, err := r.value(0, 7)
	if err != nil {
		return 0, false, err
	}
	if n == 0 {
		b, err := r.bits.read(8)
		return byte(b), true, err
	}
	dist, err := r.value(9, 13)
	if err != nil {
		return 0, false, err
	}
	return 0, false, r.match(n+minMatch-1, dist)
}

// value is decode_val: ones, up to to-from of them, say how many more bits
// the value has than from.
func (r *Reader) value(from, to int) (int, error) {
	n, add := from, 0
	for ; n < to; n++ {
		b, err := r.bits.read(1)
		if err != nil {
			return 0, err
		}
		if b == 0 {
			break
		}
		add += 1 << n
	}
	v, err := r.bits.read(n)
	return v + add, err
}

// block is begin_new_block: the count of the commands of a block, and its
// codes.
func (r *Reader) block() error {
	n, err := r.bits.read(16)
	if err != nil {
		return err
	}
	r.commandsLeft = n
	// The offsets field holds the codes for the lengths, until the codes of
	// the commands are read.
	if err := r.lengths(&r.offsets, 5, numLengths, true); err != nil {
		return err
	}
	if err := r.commandLengths(); err != nil {
		return err
	}
	return r.lengths(&r.offsets, 5, numOffsets, false)
}

// lengths is read_temp_tree, with skip, and read_offset_tree, without it. It
// reads the lengths of at most limit codes.
func (r *Reader) lengths(t *tree, width, limit int, skip bool) error {
	n, err := r.bits.read(width)
	if err != nil {
		return err
	}
	if n == 0 {
		c, err := r.bits.read(width)
		t.single(c)
		return err
	}
	if n > limit {
		return fmt.Errorf("%w: a table of %d codes, and the most is %d", ErrCorrupt, n, limit)
	}
	var lens [numLengths]byte
	for i := 0; i < n; i++ {
		if skip && i == 3 {
			k, err := r.bits.read(2)
			if err != nil {
				return err
			}
			if i += k; i >= n {
				break
			}
		}
		if lens[i], err = r.codeLength(); err != nil {
			return err
		}
	}
	return t.build(lens[:n])
}

// codeLength is read_code_length: 3 bits, and for 7, a one for each more.
func (r *Reader) codeLength() (byte, error) {
	n, err := r.bits.read(3)
	if err != nil || n < 7 {
		return byte(n), err
	}
	for {
		b, err := r.bits.read(1)
		if err != nil || b == 0 {
			return byte(n), err
		}
		if n++; n > maxCodeLen {
			return 0, fmt.Errorf("%w: a code of more than %d bits", ErrCorrupt, maxCodeLen)
		}
	}
}

// commandLengths is read_command_tree.
func (r *Reader) commandLengths() error {
	n, err := r.bits.read(9)
	if err != nil {
		return err
	}
	if n == 0 {
		c, err := r.bits.read(9)
		r.commands.single(c)
		return err
	}
	if n > numCommands {
		return fmt.Errorf("%w: a table of %d commands, and the most is %d", ErrCorrupt, n, numCommands)
	}
	var lens [numCommands]byte
	for i := 0; i < n; {
		c, err := r.offsets.read(&r.bits)
		if err != nil {
			return err
		}
		if c >= numLengths {
			return fmt.Errorf("%w: a code %d for a length", ErrCorrupt, c)
		}
		k := 1
		switch c {
		case 0:
		case 1:
			k, err = r.bits.read(4)
			k += 3
		case 2:
			k, err = r.bits.read(9)
			k += 20
		default:
			lens[i] = byte(c - 2)
		}
		if err != nil {
			return err
		}
		i += k
	}
	return r.commands.build(lens[:n])
}
