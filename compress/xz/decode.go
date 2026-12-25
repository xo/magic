package xz

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"io"

	"github.com/ulikunitz/xz/lzma"
)

// This file reads the structure of an xz stream, as the stream decoder of
// liblzma does, and leaves the LZMA data to github.com/ulikunitz/xz/lzma.
// The reader of xz in that module gives nothing of a chunk that is cut short,
// goes on after the first stream, and has one kind of error. liblzma gives
// what it decoded, stops after the first stream, and has a code for each
// kind of fault.
//
// The checks and their order follow stream_decoder.c, block_decoder.c,
// block_header_decoder.c, filter_flags_decoder.c, index_hash.c, vli_decoder.c
// and alone_decoder.c of src/liblzma/common, and lzma2_decoder.c of
// src/liblzma/lzma, of xz 5.8.5. They are under the license 0BSD, which asks
// for no notice.

// code is an lzma_ret of liblzma, which libmagic prints as "unxz error %d".
type code int

// Error implements error.
func (c code) Error() string { return fmt.Sprintf("unxz error %d", int(c)) }

// The codes that a decoder gives.
const (
	errFormat  code = 7
	errOptions code = 8
	errData    code = 9
)

// errCut reports that the data ends before the stream ends. liblzma gives the
// output so far, and no error.
var errCut = errors.New("xz: the stream is not complete")

// errFull reports that the output is full before the data of a block ends.
// decodeXZ gives no error for it either.
var errFull = errors.New("xz: the output is full")

const (
	headerSize   = 12  // of the header and the footer of a stream
	unknown      = -1  // a size that the header of a block does not give
	longestMatch = 273 // of LZMA
)

// decoder is the state of decodeXZ. src holds the bytes that are not read.
type decoder struct {
	src   []byte
	out   []byte
	limit int
	check byte // the type of the check of each block
	sizes []blockSize
}

// blockSize is a record of the index: the size of a block without its
// padding, and the size of its data.
type blockSize struct{ unpadded, data uint64 }

// decodeXZ is uncompressxzlib of compress.c on xz data: one call of
// lzma_code, which gives what it can decode, at most limit bytes.
func decodeXZ(src []byte, limit int) ([]byte, error) {
	d := &decoder{src: src, limit: limit}
	if err := d.stream(); err != nil && !errors.Is(err, errCut) && !errors.Is(err, errFull) {
		return nil, err
	}
	return d.out, nil
}

// next returns the next n bytes.
func (d *decoder) next(n int) ([]byte, error) {
	if len(d.src) < n {
		return nil, errCut
	}
	b := d.src[:n]
	d.src = d.src[n:]
	return b, nil
}

// stream is stream_decode of liblzma, for one stream.
func (d *decoder) stream() error {
	h, err := d.next(headerSize)
	if err != nil {
		return err
	}
	switch {
	case !bytes.HasPrefix(h, []byte("\xFD7zXZ\x00")):
		return errFormat
	case crc32.ChecksumIEEE(h[6:8]) != binary.LittleEndian.Uint32(h[8:]):
		return errData
	case h[6] != 0 || h[7]&0xf0 != 0:
		return errOptions
	}
	d.check = h[7]
	for {
		if len(d.src) == 0 {
			return errCut
		}
		if d.src[0] == 0 {
			break
		}
		if err := d.block(); err != nil {
			return err
		}
	}
	start := d.src
	if err := d.index(); err != nil {
		return err
	}
	size := len(start) - len(d.src)
	f, err := d.next(headerSize)
	if err != nil {
		return err
	}
	switch {
	case string(f[10:]) != "YZ" || crc32.ChecksumIEEE(f[4:10]) != binary.LittleEndian.Uint32(f):
		return errData
	case f[8] != 0 || f[9]&0xf0 != 0:
		return errOptions
	case uint64(size) != (uint64(binary.LittleEndian.Uint32(f[4:]))+1)*4 || f[9] != d.check:
		return errData
	}
	return nil
}

// index reads the index, which must hold the sizes of the blocks.
func (d *decoder) index() error {
	start := d.src
	d.src = d.src[1:]
	n, err := d.vli()
	if err != nil {
		return err
	}
	if n != uint64(len(d.sizes)) {
		return errData
	}
	same := true
	for _, s := range d.sizes {
		unpadded, err := d.vli()
		if err != nil {
			return err
		}
		data, err := d.vli()
		if err != nil {
			return err
		}
		same = same && s == blockSize{unpadded, data}
	}
	if err := d.padding(len(start) - len(d.src)); err != nil {
		return err
	}
	if !same {
		return errData
	}
	sum := crc32.ChecksumIEEE(start[:len(start)-len(d.src)])
	b, err := d.next(4)
	if err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(b) != sum {
		return errData
	}
	return nil
}

// padding reads the zeros that follow n bytes up to a multiple of four.
func (d *decoder) padding(n int) error {
	for ; n%4 != 0; n++ {
		b, err := d.next(1)
		if err != nil {
			return err
		}
		if b[0] != 0 {
			return errData
		}
	}
	return nil
}

// vli reads a number of xz.
func (d *decoder) vli() (uint64, error) {
	v, n, err := vli(d.src)
	d.src = d.src[n:]
	return v, err
}

// vli is lzma_vli_decode: a number of at most 9 bytes in its shortest form,
// and its size.
func vli(b []byte) (uint64, int, error) {
	const longest = 9
	var v uint64
	for i, c := range b {
		v |= uint64(c&0x7f) << (7 * i)
		switch {
		case c&0x80 == 0 && c == 0 && i > 0:
			return 0, i + 1, errData
		case c&0x80 == 0:
			return v, i + 1, nil
		case i+1 == longest:
			return 0, i + 1, errData
		}
	}
	return 0, len(b), errCut
}

// block reads one block: its header, its LZMA2 data, the padding and the
// check.
func (d *decoder) block() error {
	h, err := d.next((int(d.src[0]) + 1) * 4)
	if err != nil {
		return err
	}
	body := h[:len(h)-4]
	if crc32.ChecksumIEEE(body) != binary.LittleEndian.Uint32(h[len(body):]) {
		return errData
	}
	head, err := readBlockHeader(body)
	if err != nil {
		return err
	}
	data, room := d.src, d.limit-len(d.out)
	if head.packed != unknown && head.packed < int64(len(data)) {
		data = data[:head.packed]
	}
	if head.size != unknown && head.size < int64(room) {
		room = int(head.size)
	}
	out, n, err := head.decode(data, room)
	start, given := len(d.out), int64(len(out))
	d.out = append(d.out, out...)
	switch {
	case errors.Is(err, errCut) && int64(len(data)) == head.packed && (len(d.out) < d.limit || given == head.size),
		errors.Is(err, errFull) && given == head.size:
		// The header gives the block fewer bytes than it needs.
		return errData
	case err != nil:
		return err
	case head.size != unknown && given != head.size, head.packed != unknown && int64(n) != head.packed:
		return errData
	}
	d.src = d.src[n:]
	if err := d.padding(n); err != nil {
		return err
	}
	sum, err := d.next(checkSizes[d.check])
	if err != nil {
		return err
	}
	if exp := checkSum(d.check, d.out[start:]); exp != nil && !bytes.Equal(sum, exp) {
		return errData
	}
	d.sizes = append(d.sizes, blockSize{uint64(len(h) + n + len(sum)), uint64(given)})
	return nil
}

// checkSum returns the check of b, or nil for a type that liblzma does not
// know. liblzma reads the check of such a type, and does not compare it.
func checkSum(typ byte, b []byte) []byte {
	switch typ {
	case 0x01:
		return binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(b))
	case 0x04:
		return binary.LittleEndian.AppendUint64(nil, crc64.Checksum(b, crc64.MakeTable(crc64.ECMA)))
	case 0x0a:
		s := sha256.Sum256(b)
		return s[:]
	}
	return nil
}

// blockHeader is the header of a block.
type blockHeader struct {
	packed, size int64    // the sizes of the block, or unknown
	filters      []filter // the filters before LZMA2, in the order of the header
	dict         uint32   // the size of the dictionary
}

// readBlockHeader is lzma_block_header_decode, and the checks of the filters
// of lzma_block_decoder_init.
func readBlockHeader(h []byte) (blockHeader, error) {
	b := blockHeader{packed: unknown, size: unknown}
	flags := h[1]
	if flags&0x3c != 0 {
		return b, errOptions
	}
	var err error
	r := &decoder{src: h[2:]}
	number := func() uint64 {
		if err != nil {
			return 0
		}
		var v uint64
		if v, err = r.vli(); err != nil {
			// A number that the header cuts short is a fault.
			err = errData
		}
		return v
	}
	if flags&0x40 != 0 {
		if b.packed = int64(number()); b.packed == 0 {
			return b, errData
		}
	}
	if flags&0x80 != 0 {
		b.size = int64(number())
	}
	order := true
	count := int(flags & 3)
	for i := range count + 1 {
		id, n := number(), number()
		if err != nil || id >= 1<<62 || n > uint64(len(r.src)) {
			return b, errData
		}
		props := r.src[:n]
		r.src = r.src[n:]
		if id != filterLZMA2 {
			f, err := newFilter(id, props)
			if err != nil {
				return b, err
			}
			order = order && i < count && f.aligned()
			b.filters = append(b.filters, f)
			continue
		}
		if n != 1 || props[0] > 40 {
			return b, errOptions
		}
		order = order && i == count
		// The size is a uint32, so that 4 GiB less one fits on a system of 32
		// bits.
		b.dict = 0xffffffff
		if p := props[0]; p < 40 {
			b.dict = (2 | uint32(p&1)) << (p/2 + 11)
		}
	}
	for _, c := range r.src {
		if c != 0 {
			return b, errOptions
		}
	}
	if !order {
		// liblzma checks the order of the filters and the start offsets after
		// the whole header.
		return b, errOptions
	}
	return b, nil
}

// decode decodes the data of a block at the start of src, and gives at most
// room bytes. It returns the size of the data in src. The error is errCut
// when src ends before the data does, and errFull when room does.
func (b *blockHeader) decode(src []byte, room int) ([]byte, int, error) {
	if len(b.filters) == 0 {
		return lzma2(src, b.dict, room)
	}
	s := &source{src: src, dict: b.dict, room: -1}
	if err := s.need(room); err != nil {
		return nil, 0, err
	}
	var c coder = s
	for i := len(b.filters) - 1; i >= 0; i-- {
		c = b.filters[i].coderOf(c)
	}
	// Room for all of the data is as good as more room. A block can be small,
	// and a stream can have many of them.
	out := make([]byte, min(room, len(s.data)))
	n, end, err := c.code(out)
	switch {
	case err != nil:
		return nil, 0, err
	case !end && errors.Is(s.err, errCut):
		return out[:n], s.size, errCut
	case !end:
		return out[:n], s.size, errFull
	}
	return out[:n], s.size, nil
}

// source is the coder that gives the LZMA2 data of a block to the filters. A
// filter asks for the output, and then for the few bytes after it that it
// needs to finish the last instruction. So source decodes a little more than
// the output.
type source struct {
	src  []byte
	dict uint32

	data []byte
	room int // the room that data was decoded for, or -1
	size int // the size of the data in src, when err is nil
	err  error
	pos  int
}

// need decodes src for at least room bytes of output. liblzma finds only the
// faults that it reaches, so need decodes for room bytes alone when there is
// a fault after them.
func (s *source) need(room int) error {
	// more is over what three filters of ia64 ask for: 32 bytes each.
	const more = 128
	if room <= s.room {
		return nil
	}
	for _, r := range [2]int{room + more, room} {
		s.room = r
		s.data, s.size, s.err = lzma2(s.src, s.dict, r)
		if s.err == nil || errors.Is(s.err, errCut) || errors.Is(s.err, errFull) {
			return nil
		}
	}
	return s.err
}

// code implements coder.
func (s *source) code(out []byte) (int, bool, error) {
	if err := s.need(s.pos + len(out)); err != nil {
		return 0, false, err
	}
	n := copy(out, s.data[s.pos:])
	s.pos += n
	return n, s.err == nil && s.pos == len(s.data), nil
}

// lzma2 decodes the LZMA2 data at the start of src, and gives at most room
// bytes. It returns the size of the data in src. The error is errCut when src
// ends before the data does, and errFull when there are more than room bytes.
func lzma2(src []byte, dict uint32, room int) ([]byte, int, error) {
	// Find the chunks that are complete, up to the one that fills the
	// output.
	var (
		out         []byte
		whole, size int
		s           = chunkState{first: true, props: true}
		c           chunk
		end         error
	)
	for size <= room {
		if c, end = s.next(src[whole:]); end != nil {
			break
		}
		whole += c.header + c.packed
		size += c.size
		if c.control == chunkEnd {
			break
		}
	}
	// The reader of LZMA2 drops the last part of a chunk that is cut short,
	// and cutChunk does not. But cutChunk knows no chunk that goes on from
	// the one before it, so the reader gets that too.
	data, total := src[:whole], size
	goesOn := errors.Is(end, errCut) && c.packed > 0 && c.control >= chunkLZMA && c.control < chunkNew
	if goesOn {
		data, total = src, size+c.size
	} else {
		// The end of the data, which the whole chunks may not have.
		data = append(data[:whole:whole], chunkEnd)
	}
	if total > 0 {
		var err error
		out, err = readLZMA2(data, dictSize(dict, total), room, goesOn)
		if err != nil && total > room {
			// The reader decodes until its dictionary is full, so the fault
			// can be after room bytes, which liblzma does not reach. This
			// dictionary is full after them.
			out, err = readLZMA2(data, room+longestMatch, room, goesOn)
		}
		if err != nil {
			return nil, 0, err
		}
	}
	switch {
	case size > room:
		return out, whole, errFull
	case errors.Is(end, errCut) && !goesOn:
		part, err := cutChunk(c, src[whole:], dict, room-size)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, part...)
	}
	return out, whole, end
}

// readLZMA2 decodes the chunks of src, and gives at most limit bytes. cut
// reports that src does not hold the last chunk whole.
func readLZMA2(src []byte, dict, limit int, cut bool) ([]byte, error) {
	r, err := lzma.Reader2Config{DictCap: max(dict, lzma.MinDictCap)}.NewReader2(bytes.NewReader(src))
	if err != nil {
		return nil, errData
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)))
	if err != nil && (!cut || cutOrData(err) != nil) {
		return nil, errData
	}
	return out, nil
}

// dictSize returns the room for a dictionary of dict bytes that holds at
// most size bytes. The header of damaged data can name up to 4 GiB.
func dictSize(dict uint32, size int) int {
	return max(int(min(uint64(dict), uint64(size))), lzma.MinDictCap)
}

// chunk is the header of a chunk of LZMA2.
type chunk struct {
	control byte
	header  int // the size of the header
	packed  int // the size of the data after it
	size    int // the size of what the data decodes to
}

// The control byte of a chunk of LZMA2. A chunk of LZMA data has the five
// high bits of its size in the control byte.
const (
	chunkEnd     = 0x00
	chunkCopyNew = 0x01 // a copy, after a reset of the dictionary
	chunkCopy    = 0x02
	chunkLZMA    = 0x80
	chunkProps   = 0xc0 // LZMA with new properties
	chunkNew     = 0xe0 // LZMA with new properties and a reset
)

// chunkState is what the next chunk must set: the dictionary in the first
// chunk, and the properties in the first chunk of LZMA after each reset.
type chunkState struct{ first, props bool }

// next reads the header of the chunk at the start of b, as lzma2_decode. It
// returns errCut when b does not hold the whole chunk.
func (s *chunkState) next(b []byte) (chunk, error) {
	if len(b) == 0 {
		return chunk{}, errCut
	}
	c := chunk{control: b[0], header: 1}
	switch {
	case c.control == chunkEnd:
		return c, nil
	case c.control == chunkCopyNew || c.control >= chunkNew:
		s.first, s.props = false, true
	case s.first:
		return c, errData
	}
	switch {
	case c.control >= chunkProps:
		s.props = false
	case c.control >= chunkLZMA && s.props, c.control > chunkCopy && c.control < chunkLZMA:
		return c, errData
	}
	at := func(i int) int { return int(binary.BigEndian.Uint16(b[i:])) + 1 }
	switch {
	case c.control < chunkLZMA:
		if c.header = 3; len(b) < c.header {
			return c, errCut
		}
		c.packed, c.size = at(1), at(1)
	default:
		if c.header = 5; c.control >= chunkProps {
			c.header = 6
		}
		if len(b) < c.header {
			return c, errCut
		}
		c.packed, c.size = at(3), int(c.control&0x1f)<<16+at(1)
	}
	if len(b) < c.header+c.packed {
		return c, errCut
	}
	return c, nil
}

// cutChunk decodes the chunk c at the start of b, which b does not hold
// whole, as far as the data goes, and gives at most room bytes. The reader of
// .lzma gives what it decoded before the end, but it can decode only a chunk
// of LZMA that starts with new properties and an empty dictionary.
func cutChunk(c chunk, b []byte, dict uint32, room int) ([]byte, error) {
	switch {
	case c.packed == 0:
		// The header is cut too.
		return nil, nil
	case c.control < chunkLZMA:
		b = b[c.header:]
		return b[:min(len(b), room)], nil
	}
	h := make([]byte, lzma.HeaderLen, lzma.HeaderLen+len(b))
	h[0] = b[c.header-1]
	binary.LittleEndian.PutUint32(h[1:], uint32(dictSize(dict, c.size)))
	binary.LittleEndian.PutUint64(h[5:], uint64(c.size))
	return lzmaData(append(h, b[c.header:]...), room)
}

// lzmaData decodes a stream of .lzma, as far as the data goes, and gives at
// most limit bytes.
func lzmaData(src []byte, limit int) ([]byte, error) {
	r, err := lzma.NewReader(bytes.NewReader(src))
	if err != nil {
		return nil, cutOrData(err)
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)))
	if err == nil {
		return out, nil
	}
	if err := cutOrData(err); err != nil {
		return nil, err
	}
	// The reader keeps what it decoded before the end of the input, and gives
	// it on the next read.
	rest, _ := io.ReadAll(io.LimitReader(r, int64(limit-len(out))))
	return append(out, rest...), nil
}

// cutOrData gives the error of liblzma for an error of the module. Data that
// is cut short is no error, because liblzma waits for more.
func cutOrData(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return errData
}

// decodeLZMA is uncompressxzlib of compress.c on lzma data. The header is
// that of alone_decode of liblzma, which rejects a header that no encoder
// writes, because the format has no magic.
func decodeLZMA(src []byte, limit int) ([]byte, error) {
	const (
		propsLimit = 9 * 5 * 5
		sizeLimit  = 1 << 38
	)
	if len(src) < lzma.HeaderLen {
		return nil, nil
	}
	lc, lp := src[0]%9, src[0]/9%5
	dict := binary.LittleEndian.Uint32(src[1:])
	size := binary.LittleEndian.Uint64(src[5:])
	switch {
	case src[0] >= propsLimit || lc+lp > 4,
		dict != 0xffffffff && !dictPower(dict),
		size != 1<<64-1 && size >= sizeLimit:
		return nil, errFormat
	}
	// The reader decodes until its dictionary is full to longestMatch bytes,
	// so this one gives limit bytes before a match can reach back too far.
	h := bytes.Clone(src)
	binary.LittleEndian.PutUint32(h[1:], uint32(dictSize(dict, limit+longestMatch)))
	return lzmaData(h, limit)
}

// dictPower reports whether n is a power of two, or the sum of two powers
// of two that follow each other. liblzma accepts no other dictionary.
func dictPower(n uint32) bool {
	n--
	d := n
	for _, s := range []uint{2, 3, 4, 8, 16} {
		d |= d >> s
	}
	return d == n
}
