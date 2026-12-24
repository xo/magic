// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the repair of src/recovery/rar5/implementation.rs and
// stream_record_repair of src/rar50.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package recovery

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/bits"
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
}

// overrun gives how many bytes after the protected ones the last data shard
// takes in. If one shard holds an odd number of protected bytes, RAR fills its
// last word with the byte that follows, the first of the header of the record,
// and not with the zero that it uses elsewhere.
func (c *chunk) overrun() int64 {
	start := uint64((c.plan.DataShards - 1) * c.plan.GroupSize)
	if c.protected < start {
		return 0
	}
	covered := uint64(min(c.last, c.plan.GroupSize))
	if inside := c.protected - start; covered > inside {
		return int64(covered - inside)
	}
	return 0
}

func (c *chunk) sameRecord(o *chunk) bool {
	return c.plan == o.plan && c.protected == o.protected && slices.Equal(c.states, o.states)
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
// is not one.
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
	if len(chunks) == 0 {
		return nil, ErrChunk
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
	raw := make([]byte, 8*p.DataShards)
	if err := readAt(s.r, raw, at+0x40); err != nil {
		return nil, err
	}
	c.states = make([]uint64, p.DataShards)
	for i := range c.states {
		c.states[i] = le.Uint64(raw[8*i:])
	}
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

// ChunkCounts gives the recovery shards that are good in the bytes from one
// offset to another, and the number that the record had.
func ChunkCounts(r io.ReaderAt, from, to int64) (available, expected int64, err error) {
	chunks, err := findChunks(r, from, to)
	if err != nil {
		return 0, 0, err
	}
	return countShards(chunks), chunks[0].plan.RecoveryShards, nil
}

func countShards(chunks []chunk) int64 {
	seen := make([]uint64, (math.MaxUint16+1)/64)
	var n int64
	for _, c := range chunks {
		seen[c.index/64] |= 1 << (c.index % 64)
	}
	for _, word := range seen {
		n += int64(bits.OnesCount64(word))
	}
	return n
}

// Repair5 repairs the first size bytes of an archive with the recovery record
// at from to to in r, and gives the shards that were damaged. The archive has
// readable bytes. After the protected ones, it reads only the byte that a
// record of RAR can take in. If that is out of reach, it solves for the last
// shard without a check.
//
// It fails with ErrDamage if there are fewer good chunks than damaged shards.
func Repair5(archive io.ReaderAt, size, readable int64, r io.ReaderAt, from, to int64) ([]Patch, error) {
	chunks, err := findChunks(r, from, to)
	if err != nil {
		return nil, err
	}
	return repair5(archive, size, readable, r, chunks, to-from)
}

func repair5(archive io.ReaderAt, size, readable int64, r io.ReaderAt, chunks []chunk, recordSize int64) ([]Patch, error) {
	first := &chunks[0]
	if size < 0 || first.protected != uint64(size) {
		return nil, ErrChunk
	}
	for i := range chunks[1:] {
		if !first.sameRecord(&chunks[i+1]) {
			return nil, ErrChunk
		}
	}
	p := first.plan
	if size > p.DataShards*p.GroupSize {
		return nil, ErrPrefix
	}
	covered, overrun := size, first.overrun()
	if size+overrun <= readable {
		covered += overrun
	}
	// The bytes of a shard that its CRC and the parity cover. They can go past
	// the protected ones for the last shard alone.
	last := p.DataShards - 1
	length := func(i int64) int64 {
		end := size
		if i == last {
			end = covered
		}
		return max(min(p.GroupSize, end-i*p.GroupSize), 0)
	}
	kept := func(i int64) int64 { return max(min(p.GroupSize, size-i*p.GroupSize), 0) }

	limit := workspaceLimit(size + recordSize)
	scratch := min(p.GroupSize, covered)
	if err := admitSolve(p.DataShards, 0, p.GroupSize, 0, scratch, limit); err != nil {
		return nil, err
	}
	buf := make([]byte, bufferSize)
	var damaged []int
	for i := range p.DataShards {
		var state uint64
		start := i * p.GroupSize
		err := each(archive, start, start+length(i), buf, func(b []byte) { state = UpdateState64(state, b) })
		if err != nil {
			return nil, err
		}
		if state != first.states[i] {
			damaged = append(damaged, int(i))
		}
	}
	if len(damaged) == 0 {
		return nil, nil
	}
	if len(damaged) > len(chunks) {
		return nil, fmt.Errorf("%w: %d damaged shards and %d good chunks", ErrDamage, len(damaged), len(chunks))
	}
	var output int64
	for _, i := range damaged {
		output += (kept(int64(i)) + 1) &^ 1
	}
	if err := admitSolve(p.DataShards, int64(len(damaged)), p.GroupSize, output, scratch, limit); err != nil {
		return nil, err
	}

	volumes := make([]Volume, p.DataShards)
	for i := range volumes {
		volumes[i] = section(archive, int64(i)*p.GroupSize, length(int64(i)))
	}
	patches := make([]Patch, len(damaged))
	rows, parity := make([]int, len(damaged)), make([]Volume, len(damaged))
	for i, shard := range damaged {
		volumes[shard] = Volume{}
		patches[i] = Patch{
			Offset: min(int64(shard)*p.GroupSize, size),
			Data:   make([]byte, kept(int64(shard))),
		}
		rows[i] = chunks[i].index
		parity[i] = section(r, chunks[i].offset+p.HeaderSize, p.GroupSize)
	}
	err := solve(volumes, damaged, rows, parity, p.GroupSize, func(i int, column int64, b []byte) error {
		if data := patches[i].Data; column < int64(len(data)) {
			copy(data[column:], b)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// The damage can be in the byte after the protected ones alone.
	if end := len(patches) - 1; overrun != 0 && int64(damaged[end]) == last {
		same, err := holds(archive, patches[end], buf)
		if err != nil {
			return nil, err
		}
		if same {
			patches = patches[:end]
		}
	}
	return patches, nil
}

// holds tells whether r already has the bytes of a patch.
func holds(r io.ReaderAt, patch Patch, buf []byte) (bool, error) {
	same, rest := true, patch.Data
	err := each(r, patch.Offset, patch.Offset+int64(len(rest)), buf, func(b []byte) {
		same = same && bytes.Equal(b, rest[:len(b)])
		rest = rest[len(b):]
	})
	return same, err
}

// Record is a recovery record of RAR 5 that was found by its chunks.
type Record struct {
	Plan Plan
	// Protected is the bytes before the record that it protects.
	Protected int64
	// Start and End are where the record is. End can be past the end of a cut
	// archive.
	Start, End int64
	// Available is the recovery shards that are good.
	Available int64

	r          io.ReaderAt
	chunks     []chunk
	recordSize int64
}

// FindRecord finds the recovery record in the bytes of r from one offset to
// another. If they hold chunks of more than one record, it takes the one that
// protects the most, because an archive stored inside this one has a smaller
// record.
func FindRecord(r io.ReaderAt, from, to int64) (*Record, error) {
	return findRecord(r, from, to, from, to)
}

// findRecord takes only the chunks that start from within to end.
func findRecord(r io.ReaderAt, from, to, within, end int64) (*Record, error) {
	found, err := findChunks(r, from, to)
	if err != nil {
		return nil, err
	}
	var most uint64
	found = slices.DeleteFunc(found, func(c chunk) bool { return c.offset < within || c.offset >= end })
	for i := range found {
		most = max(most, found[i].protected)
	}
	found = slices.DeleteFunc(found, func(c chunk) bool { return c.protected != most })
	if len(found) == 0 {
		return nil, ErrChunk
	}
	if most > math.MaxInt64 {
		return nil, ErrPlan
	}
	rec := &Record{
		Plan: found[0].plan, Protected: int64(most), Start: -1,
		Available: countShards(found), r: r, chunks: found,
	}
	for i := range found {
		c := &found[i]
		rec.recordSize += c.plan.ShardSize
		start := c.offset - int64(c.index)*rec.Plan.ShardSize
		if start >= from && (rec.Start < 0 || start < rec.Start) {
			rec.Start = start
		}
	}
	if rec.Start < 0 {
		return nil, ErrChunk
	}
	rec.End = rec.Start + rec.Plan.RecoveryShards*rec.Plan.ShardSize
	return rec, nil
}

// Repair repairs the protected bytes of an archive that has size bytes, as
// Repair5 does.
func (rec *Record) Repair(archive io.ReaderAt, size int64) ([]Patch, error) {
	return repair5(archive, rec.Protected, size, rec.r, rec.chunks, rec.recordSize)
}

// Complete tells whether every chunk is good and inside the size bytes of an
// archive.
func (rec *Record) Complete(size int64) bool {
	return rec.Available == rec.Plan.RecoveryShards && rec.End <= size
}

// CanRebuild tells whether a repair of an archive of size bytes makes the whole
// record again. rars does not do that for a record that is large next to the
// archive, or that has more than 256 MiB of parity, and this package follows.
func (rec *Record) CanRebuild(size int64) bool {
	p := rec.Plan
	payload, err := p.PayloadSize()
	parity := p.RecoveryShards * p.GroupSize
	if err != nil || parity > maxRebuild || rec.Protected > p.GroupSize*p.DataShards {
		return false
	}
	need := 2*p.DataShards*p.RecoveryShards + parity + p.RecoveryShards*bufferCost +
		8*p.DataShards + 3*payload + min(max(p.GroupSize, 1), 256<<10) + p.HeaderSize
	return need <= workspaceLimit(size)
}

// Report tells what a repair of an archive changed.
type Report struct {
	// Changed tells whether the output differs from the input.
	Changed bool
	// DataRepaired tells whether protected bytes changed.
	DataRepaired bool
	// RecordRebuilt tells whether the recovery record was made again.
	RecordRebuilt bool
	// EndRebuilt tells whether the end header was made again.
	EndRebuilt bool
	// Available and Expected are the good recovery shards and all of them.
	Available, Expected int64
}

// maxCutEnd is the size of an encrypted end header of RAR 5. Fewer bytes after
// a record can be the start of an end header.
const maxCutEnd = 32

// EndHeader makes the end header of an archive that was cut. It gets the
// repaired archive up to the end of the recovery record, and the fewer than 32
// bytes that follow. It gives nil if these are no end header that was cut, and
// then they stay.
type EndHeader func(archive io.ReaderAt, size int64, tail []byte) ([]byte, error)

// WriteRepaired writes the repaired archive, which has size bytes before the
// repair. It repairs the protected bytes, and makes the record again if chunks
// are missing and CanRebuild allows it. The function end can be nil. Every check
// is made before the first write.
func (rec *Record) WriteRepaired(w io.Writer, archive io.ReaderAt, size int64, end EndHeader) (Report, error) {
	report := Report{Available: rec.Available, Expected: rec.Plan.RecoveryShards}
	if rec.Protected > size || rec.Start < rec.Protected {
		return report, ErrChunk
	}
	patches, err := rec.Repair(archive, size)
	if err != nil {
		return report, err
	}
	buf := make([]byte, bufferSize)
	for _, patch := range patches {
		same, err := holds(archive, patch, buf)
		if err != nil {
			return report, err
		}
		report.DataRepaired = report.DataRepaired || !same
	}
	complete := rec.Complete(size)
	report.RecordRebuilt = !complete && rec.CanRebuild(size)

	repaired := Patched(archive, patches)
	rebuild := func(w io.Writer) error {
		_, err := EncodeRecord(w, repaired, rec.Protected, rec.Plan, EncodeOptions{Memory: maxRebuild})
		return err
	}
	// The end header is made from the whole archive, so the record is held for
	// it.
	var record *Memory
	var endHeader []byte
	if (complete || report.RecordRebuilt) && size-rec.End < maxCutEnd && end != nil {
		whole := repaired
		if report.RecordRebuilt {
			var b bytes.Buffer
			if err := rebuild(&b); err != nil {
				return report, err
			}
			record = &Memory{data: b.Bytes()}
			whole = &joined{archive: repaired, record: record, start: rec.Start}
		}
		tail := make([]byte, max(size-rec.End, 0))
		if err := readAt(archive, tail, rec.End); err != nil {
			return report, err
		}
		if endHeader, err = end(whole, rec.End, tail); err != nil {
			return report, err
		}
		report.EndRebuilt = endHeader != nil
	}

	recordChanged := false
	if !report.RecordRebuilt {
		stop := size
		if report.EndRebuilt {
			stop = rec.End
		}
		if err := copyRange(w, repaired, 0, stop, buf); err != nil {
			return report, err
		}
	} else {
		if err := copyRange(w, repaired, 0, rec.Start, buf); err != nil {
			return report, err
		}
		c := &comparer{w: w, r: archive, at: rec.Start, size: size, buf: buf, same: true}
		if record != nil {
			_, err = c.Write(record.Bytes())
		} else {
			err = rebuild(c)
		}
		if err != nil {
			return report, err
		}
		recordChanged = !c.same
		if !report.EndRebuilt {
			if err := copyRange(w, archive, rec.End, size, buf); err != nil {
				return report, err
			}
		}
	}
	if report.EndRebuilt {
		if _, err := w.Write(endHeader); err != nil {
			return report, err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
	}
	report.Changed = report.DataRepaired || recordChanged || report.EndRebuilt
	return report, nil
}

// comparer writes to w, and tells whether r already had the same bytes.
type comparer struct {
	w        io.Writer
	r        io.ReaderAt
	at, size int64
	buf      []byte
	same     bool
}

func (c *comparer) Write(p []byte) (int, error) {
	if c.same && int64(len(p)) > c.size-c.at {
		c.same = false
	}
	if c.same {
		var err error
		if c.same, err = holds(c.r, Patch{Offset: c.at, Data: p}, c.buf); err != nil {
			return 0, err
		}
	}
	c.at += int64(len(p))
	return c.w.Write(p) //nolint:wrapcheck // the error of the reader or the output, as it is
}

// joined reads an archive with another recovery record from start on.
type joined struct {
	archive io.ReaderAt
	record  *Memory
	start   int64
}

func (j *joined) ReadAt(p []byte, off int64) (int, error) {
	if off >= j.start {
		return j.record.ReadAt(p, off-j.start)
	}
	n := min(int64(len(p)), j.start-off)
	done, err := j.archive.ReadAt(p[:n], off)
	if int64(done) < n || n == int64(len(p)) {
		return done, err //nolint:wrapcheck // the error of the reader, as it is
	}
	more, err := j.record.ReadAt(p[n:], 0)
	return done + more, err
}

// RepairOptions says what the caller of RepairArchive5 knows.
type RepairOptions struct {
	// Start and End are the bytes where a parsed header says that the record is.
	// If End is zero, the repair looks everywhere.
	Start, End int64
	// EndHeader makes an end header that is missing. It can be nil.
	EndHeader EndHeader
}

// RepairArchive5 finds the recovery record in an archive of size bytes by its
// chunks, without a look at the headers, and writes the repaired archive.
func RepairArchive5(w io.Writer, archive io.ReaderAt, size int64, o RepairOptions) (Report, error) {
	if o.End == 0 {
		o.Start, o.End = 0, size
	}
	rec, err := findRecord(archive, 0, size, o.Start, o.End)
	if err != nil {
		return Report{}, err
	}
	return rec.WriteRepaired(w, archive, size, o.EndHeader)
}
