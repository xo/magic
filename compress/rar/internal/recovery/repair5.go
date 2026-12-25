// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the repair of src/recovery/rar5/implementation.rs and
// stream_record_repair of src/rar50.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package recovery

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"

	"github.com/xo/magic/compress/rar/internal/reedsolomon"
)

// rars refuses a repair that would need far more memory than its input
// explains, and it counts by the sizes of its own values on 64 bits. This
// package needs less, but it refuses the same data. A record that rars does not
// rebuild stays damaged in the output, so the limits change what a repair
// gives.
const (
	workspaceFloor  = 256 << 20
	workspaceFactor = 4
	maxRebuild      = 256 << 20

	rowCost    = 192
	shardCost  = 41
	bufferCost = 2 * 40
)

func workspaceLimit(input int64) int64 {
	if input > math.MaxInt64/workspaceFactor {
		return math.MaxInt64
	}
	return max(workspaceFloor, input*workspaceFactor)
}

// admitSolve checks the memory of a repair against a limit. Shards have at most
// 2^32 bytes and there are fewer than 2^16, so nothing here overflows.
func admitSolve(data, damaged, shard, output, scratch, limit int64) error {
	need := 6*damaged*damaged + damaged*shard + damaged*rowCost + data*shardCost + output + scratch
	if need > limit {
		return fmt.Errorf("%w: %d bytes with a limit of %d", ErrWorkspace, need, limit)
	}
	return nil
}

// chunk is a good chunk of a recovery record.
type chunk struct {
	// offset is where it is in the reader that it was found in.
	offset    int64
	plan      Plan
	protected uint64
	// last is the size that the header gives for the last data shard.
	last   int64
	index  int
	states []uint64
	// mark is the last field of the header. rars puts the CRC-64 of the first row
	// of parity there. The rar of RARLAB puts a running CRC-64 of the headers that
	// it wrote there, and only wants the same value in every chunk. So nothing
	// can be learned from it, and a chunk that is made again must repeat it.
	mark uint64
}

// chunkScanner finds the chunks in a part of a file.
type chunkScanner struct {
	r        io.ReaderAt
	from, to int64

	// win holds the bytes at winAt.
	win   []byte
	winAt int64
	buf   []byte

	// spent counts the bytes of bad chunks. Past a multiple of the input, the
	// scanner turns to sums, so that made-up chunks inside each other do not
	// take quadratic time.
	spent int64
	sums  []uint64
}

const (
	scanWindow = 64 << 10
	sumStep    = 4 << 10
)

// findChunks gives the good chunks from one offset to another, and skips what
// is not one. It gives none without an error.
func findChunks(r io.ReaderAt, from, to int64) ([]chunk, error) {
	s := &chunkScanner{r: r, from: from, to: to, buf: make([]byte, bufferSize)}
	var chunks []chunk
	for at := from; ; {
		start, err := s.marker(at)
		if err != nil {
			return nil, err
		}
		if start < 0 {
			break
		}
		c, err := s.chunkAt(start)
		if err != nil {
			return nil, err
		}
		if c == nil {
			at = start + 1
			continue
		}
		if len(chunks) > 0 && slices.Equal(c.states, chunks[0].states) {
			c.states = chunks[0].states
		}
		chunks = append(chunks, *c)
		at = start + c.plan.ShardSize
	}
	return chunks, nil
}

// load gives n bytes at an offset, or fewer at the end. They are good until the
// next call.
func (s *chunkScanner) load(at, n int64) ([]byte, error) {
	if end := s.winAt + int64(len(s.win)); at < s.winAt || min(at+n, s.to) > end {
		if s.win == nil {
			s.win = make([]byte, 0, scanWindow)
		}
		win := s.win[:max(min(int64(cap(s.win)), s.to-at), 0)]
		s.win = s.win[:0]
		if err := readAt(s.r, win, at); err != nil {
			return nil, err
		}
		s.win, s.winAt = win, at
	}
	win := s.win[at-s.winAt:]
	return win[:min(n, int64(len(win)))], nil
}

// marker gives the offset of the next {RB}, or -1.
func (s *chunkScanner) marker(at int64) (int64, error) {
	for at < s.to {
		b, err := s.load(at, 4)
		if err != nil {
			return 0, err
		}
		if len(b) < 4 {
			break
		}
		b = s.win[at-s.winAt:]
		if i := bytes.Index(b, []byte("{RB}")); i >= 0 {
			return at + int64(i), nil
		}
		// The marker can start in the last three bytes.
		at += int64(len(b) - 3)
	}
	return -1, nil
}

// chunkAt reads the chunk at an offset. It gives nil if there is none. The
// fields are checked before the data is read, so a marker in other data costs
// little.
func (s *chunkScanner) chunkAt(at int64) (*chunk, error) {
	head, err := s.load(at, chunkHeader)
	if err != nil || len(head) < chunkHeader {
		return nil, err
	}
	le := binary.LittleEndian
	c := &chunk{
		offset: at,
		plan: Plan{
			DataShards:     int64(le.Uint16(head[0x3a:])),
			RecoveryShards: int64(le.Uint16(head[0x3c:])),
			HeaderSize:     int64(le.Uint32(head[0x10:])),
			ShardSize:      int64(le.Uint32(head[0x0c:])),
		},
		protected: le.Uint64(head[0x22:]),
		last:      int64(le.Uint32(head[0x1e:])),
		index:     int(le.Uint16(head[0x3e:])),
	}
	p := &c.plan
	p.GroupSize = p.ShardSize - p.HeaderSize
	want := le.Uint64(head[0x04:])
	if p.DataShards == 0 || p.RecoveryShards == 0 ||
		p.DataShards+p.RecoveryShards > reedsolomon.Order16 ||
		p.HeaderSize != chunkHeader+8*p.DataShards ||
		p.GroupSize < 0 || p.GroupSize&1 != 0 ||
		le.Uint64(head[0x2a:]) != uint64(p.GroupSize) ||
		le.Uint64(head[0x32:]) != uint64(p.ShardSize) ||
		p.ShardSize > s.to-at ||
		int64(c.index) >= p.RecoveryShards ||
		head[0x14] != 1 || head[0x15] != 1 {
		return nil, nil
	}

	good, err := s.checksum(at+0x0c, at+p.ShardSize, want)
	if err != nil || !good {
		return nil, err
	}
	raw := make([]byte, 8*p.DataShards+8)
	if err := readAt(s.r, raw, at+0x40); err != nil {
		return nil, err
	}
	c.states = make([]uint64, p.DataShards)
	for i := range c.states {
		c.states[i] = le.Uint64(raw[8*i:])
	}
	c.mark = le.Uint64(raw[8*p.DataShards:])
	return c, nil
}

// checksum tells whether the bytes from start to end have a CRC-64.
func (s *chunkScanner) checksum(start, end int64, want uint64) (bool, error) {
	if s.spent <= 2*(s.to-s.from) {
		// ^0 is the state that CRC-64 starts from, and flips again at its end.
		state := ^uint64(0)
		err := each(s.r, start, end, s.buf, func(b []byte) { state = UpdateState64(state, b) })
		good := ^state == want
		if !good {
			s.spent += end - start
		}
		return good, err
	}
	if s.sums == nil {
		s.sums = make([]uint64, 1, (s.to-s.from)/sumStep+1)
		var state uint64
		err := each(s.r, s.from, s.to, make([]byte, sumStep), func(b []byte) {
			state = UpdateState64(state, b)
			s.sums = append(s.sums, state)
		})
		if err != nil {
			return false, err
		}
	}
	before, err := s.sum(start)
	if err != nil {
		return false, err
	}
	after, err := s.sum(end)
	if err != nil {
		return false, err
	}
	// The CRC is linear, so the state before the bytes counts as its shift.
	return ^(after ^ shift64(before^^uint64(0), end-start)) == want, nil
}

// sum gives the state of everything up to an offset.
func (s *chunkScanner) sum(at int64) (uint64, error) {
	step := (at - s.from) / sumStep
	state := s.sums[step]
	err := each(s.r, s.from+step*sumStep, at, s.buf, func(b []byte) { state = UpdateState64(state, b) })
	return state, err
}

// shift64 gives a state after n bytes of zeros. The state is a polynomial, and
// a byte multiplies it by x^8.
func shift64(state uint64, n int64) uint64 {
	power := uint64(1) << (63 - 8)
	for ; n > 0; n >>= 1 {
		if n&1 != 0 {
			state = multiply64(state, power)
		}
		power = multiply64(power, power)
	}
	return state
}

// multiply64 multiplies polynomials modulo that of CRC-64. The top bit is the
// term without x.
func multiply64(a, b uint64) uint64 {
	const poly = 0xc96c5795d7870f42
	var product uint64
	for a != 0 {
		product ^= b & -(a >> 63)
		b = b>>1 ^ poly&-(b&1)
		a <<= 1
	}
	return product
}

// Record is a recovery record of RAR 5 that was found by its chunks.
type Record struct {
	Plan Plan
	// Protected is the bytes before the record that it protects.
	Protected int64
	// Start and End are where the record is, with room for the chunks that are
	// not good. End can be past the end of a cut archive.
	Start, End int64

	r io.ReaderAt
	// chunks are the good chunks, one for each index at most.
	chunks []chunk
	limit  int64
}

// Available gives the number of recovery shards that are good.
func (rec *Record) Available() int64 { return int64(len(rec.chunks)) }

// recordKey tells the chunks of one record from those of another.
type recordKey struct {
	plan      Plan
	protected uint64
	last      int64
	mark      uint64
	states    uint64
}

func (c *chunk) key() recordKey {
	var sum uint64
	var b [8]byte
	for _, state := range c.states {
		binary.LittleEndian.PutUint64(b[:], state)
		sum = UpdateState64(sum, b[:])
	}
	return recordKey{plan: c.plan, protected: c.protected, last: c.last, mark: c.mark, states: sum}
}

// FindRecords finds the recovery records in the bytes of r from one offset to
// another, by their chunks alone. The one that protects the most comes first. An
// archive that is stored inside another has a smaller record. It gives none
// without an error.
//
// rars takes only the record that protects the most.
func FindRecords(r io.ReaderAt, from, to int64) ([]*Record, error) {
	found, err := findChunks(r, from, to)
	if err != nil {
		return nil, err
	}
	var records []*Record
	byKey := make(map[recordKey]*Record)
	for _, c := range found {
		p := c.plan
		start := c.offset - int64(c.index)*p.ShardSize
		if c.protected > uint64(math.MaxInt64) || int64(c.protected) > p.DataShards*p.GroupSize || start < from {
			continue
		}
		key := c.key()
		rec := byKey[key]
		if rec == nil {
			rec = &Record{Plan: p, Protected: int64(c.protected), r: r}
			byKey[key] = rec
			records = append(records, rec)
		} else {
			// Every chunk repeats the states. One copy is enough.
			c.states = rec.chunks[0].states
		}
		rec.chunks = append(rec.chunks, c)
		rec.limit += p.ShardSize
	}
	for _, rec := range records {
		rec.limit = workspaceLimit(rec.Protected + rec.limit)
		slices.SortStableFunc(rec.chunks, func(a, b chunk) int { return a.index - b.index })
		rec.chunks = slices.CompactFunc(rec.chunks, func(a, b chunk) bool { return a.index == b.index })
		// Bytes can be missing inside the record too, so each end goes by the
		// chunk that is next to it.
		first, last := &rec.chunks[0], &rec.chunks[len(rec.chunks)-1]
		rec.Start = first.offset - int64(first.index)*rec.Plan.ShardSize
		rec.End = last.offset + (rec.Plan.RecoveryShards-int64(last.index))*rec.Plan.ShardSize
	}
	slices.SortStableFunc(records, func(a, b *Record) int { return cmp.Compare(b.Protected, a.Protected) })
	return records, nil
}

// InPlace tells whether every chunk is good and where it belongs, inside the
// size bytes of an archive.
func (rec *Record) InPlace(size int64) bool {
	for i, c := range rec.chunks {
		if c.offset != rec.Start+int64(i)*rec.Plan.ShardSize {
			return false
		}
	}
	return rec.whole() && rec.End <= size
}

func (rec *Record) whole() bool { return rec.Available() == rec.Plan.RecoveryShards }

// CanRewrite tells whether Rewrite can make the whole record again for an
// archive of size bytes. rars does not make a record that is large next to the
// archive, or that has more than 256 MiB of parity, and this package follows.
func (rec *Record) CanRewrite(size int64) bool {
	if rec.whole() {
		return true
	}
	p := rec.Plan
	payload, err := p.PayloadSize()
	parity := p.RecoveryShards * p.GroupSize
	if err != nil || parity > maxRebuild {
		return false
	}
	need := 2*p.DataShards*p.RecoveryShards + parity + p.RecoveryShards*bufferCost +
		8*p.DataShards + 3*payload + min(max(p.GroupSize, 1), 256<<10) + p.HeaderSize
	return need <= workspaceLimit(size)
}

// Rewrite writes the whole record. If chunks are missing, it makes the record
// again. The body holds the protected bytes, and at least one byte after them if
// the last shard goes past them.
func (rec *Record) Rewrite(w io.Writer, body io.ReaderAt, o EncodeOptions) error {
	if !rec.whole() {
		start := (rec.Plan.DataShards - 1) * rec.Plan.GroupSize
		covered := max(rec.Protected, start+rec.length(rec.Plan.DataShards-1))
		_, err := encodeRecord(w, body, rec.Protected, covered, rec.Plan, &rec.chunks[0].mark, o)
		return err
	}
	buf := make([]byte, bufferSize)
	for _, c := range rec.chunks {
		if err := copyRange(w, rec.r, c.offset, c.offset+c.plan.ShardSize, buf); err != nil {
			return err
		}
	}
	return nil
}

// LastGood gives the offset after the last good chunk.
func (rec *Record) LastGood() int64 {
	return rec.chunks[len(rec.chunks)-1].offset + rec.Plan.ShardSize
}
