// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/rar50/write/compress.rs and src/incompressible.rs
// of the crate rars, at the commit that docs/upstream/upstreams.tsv names
// (D74).

package pack50

import (
	"errors"
	"io"
	"slices"

	"github.com/xo/magic/compress/rar/internal/match"
)

// errChanged is the error of a member that does not have its size.
var errChanged = errors.New("rar: the size of a member changed while it was read")

// Result is what a member packed to.
type Result struct {
	// Packed is the number of the bytes that Output.Write got.
	Packed int64
	// Store tells that the archive must hold the member as it is, and not the
	// bytes that Output.Write got.
	Store bool
	// Info is the compression field of the header: the version, the method,
	// the dictionary, and whether the member continues a solid stream.
	Info uint64
}

// Output takes the members in their order.
type Output interface {
	// Write takes the next packed bytes of a member. It must not keep them.
	Write(member int, packed []byte) error
	// Close takes the end of a member. A member that is not worth packing can
	// come without any Write.
	Close(member int, r Result) error
}

// Packer packs the members of one archive.
type Packer struct {
	plan
	sizes  []int64
	first  int // The first member with data.
	coder  *coder
	probe  *coder
	filter *search
	window []byte
	// history is the data before the first member, in a solid archive that goes
	// on.
	history []byte
	crew    *crew // nil if the Packer has only the goroutine of its caller.
}

// New makes a Packer for members of the given sizes.
func New(o Options, sizes []int64) (*Packer, error) {
	p, err := newPlan(o, sizes)
	if err != nil {
		return nil, err
	}
	k := &Packer{plan: p, sizes: sizes, first: len(sizes)}
	for i, n := range sizes {
		if n > 0 {
			k.first = i
			break
		}
	}
	k.crew = newCrew(o.Gang)
	k.equip()
	return k, nil
}

// equip gives the Packer the memory that it works with.
func (k *Packer) equip() {
	k.coder = newCoder(k.v7, k.parse)
	k.coder.crew = k.crew
	if k.search == Auto {
		k.filter = newSearch(k.v7, k.parse)
		k.filter.crew = k.crew
	}
}

// Clone gives a Packer that can pack other members at the same time. The archive
// must not be solid.
func (k *Packer) Clone() *Packer {
	c := &Packer{plan: k.plan, sizes: k.sizes, first: k.first, crew: k.crew}
	c.equip()
	return c
}

// Dict gives the size of the dictionary.
func (k *Packer) Dict() int64 {
	return k.dict
}

// GoOn makes the members of a solid archive go on from data that was packed
// before. The Packer needs only the last bytes of it, up to the size of the
// dictionary, and takes the slice over. Call it before Pack.
func (k *Packer) GoOn(history []byte) {
	if len(history) > k.parse.reach {
		history = history[len(history)-k.parse.reach:]
	}
	if len(history) != 0 && k.solid && k.level != 0 {
		k.history, k.first = history, -1
	}
}

// V7 tells whether the members use the algorithm of RAR 7.
func (k *Packer) V7() bool {
	return k.v7
}

// PackedMost gives the most bytes that a member of size bytes can pack to. The
// width of a size field that is written before its member depends on it.
func PackedMost(size int64) uint64 {
	const most = 5 + 1248 + 2*12
	if uint64(size) >= (1<<64-1)/most {
		return 1<<64 - 1
	}
	return uint64(size+1) * most
}

// Pack packs the members into out. open gives a reader of a member from its
// start. It can be called twice for a member of 1 MiB or more, which is judged
// by samples first. A reader that is an io.Seeker or an io.Closer is used as
// one.
func (k *Packer) Pack(open func(member int) (io.Reader, error), out Output) error {
	if k.solid && k.level != 0 {
		return k.packSolid(open, out)
	}
	for i := range k.sizes {
		if err := k.PackMember(i, open, out); err != nil {
			return err
		}
	}
	return nil
}

// PackMember packs one member of an archive that is not solid, as Pack does.
func (k *Packer) PackMember(i int, open func(member int) (io.Reader, error), out Output) error {
	size := k.sizes[i]
	if size == 0 || k.level == 0 {
		return k.close(out, i, 0, true)
	}
	if k.search != Named {
		store, err := k.looksPacked(i, size, open)
		if err != nil {
			return err
		}
		if store {
			return k.close(out, i, 0, true)
		}
	}
	m := &member{index: i, unread: size, open: open}
	defer m.close()
	n := int64(0)
	write := func(packed []byte) error {
		n += int64(len(packed))
		return out.Write(i, packed)
	}
	var err error
	if k.codesWhole(size) {
		err = k.packWhole(m, write)
	} else {
		err = k.packRuns(m, write)
	}
	if err != nil {
		return err
	}
	return k.close(out, i, n, n >= size && k.search != Named)
}

func (k *Packer) close(out Output, i int, packed int64, store bool) error {
	return out.Close(i, Result{Packed: packed, Store: store, Info: k.info(store, k.solid && i > k.first)})
}

// packWhole codes a member with filters that are chosen for all of it.
func (k *Packer) packWhole(m *member, write func([]byte) error) error {
	data := grow(k.window[:0], int(m.unread))[:m.unread]
	k.window = data[:0]
	if err := m.read(data); err != nil {
		return err
	}
	var filters []Filter
	switch {
	case k.search == Named:
		f, ok, err := k.namedFilter(0, int64(len(data)), int64(len(data)))
		if err != nil {
			return err
		}
		if ok {
			filters = []Filter{f}
		}
	case searchApplies(data):
		filters = k.filter.member(data, k.parse)
	}
	packed, err := k.coder.member(data, filters)
	if err != nil {
		return err
	}
	return write(packed)
}

// namedFilter gives the part of the named filter that is in the bytes from
// start to end of a member of size bytes. The filters convert 32-bit offsets,
// so the filter ends there.
func (k *Packer) namedFilter(start, end, size int64) (f Filter, ok bool, err error) {
	f = k.plan.filter
	from, to := f.span(size)
	if from < 0 || from >= to || to > size {
		return f, false, errRange
	}
	from, to = max(from, start), min(to, end, filterReach)
	return f.ranged(from-start, to-start), from < to, nil
}

// packRuns codes a member in runs. Each run has the end of the one before as
// its history.
func (k *Packer) packRuns(m *member, write func([]byte) error) (err error) {
	q := k.runs()
	defer func() {
		if e := q.Close(); err == nil {
			err = e
		}
	}()
	var (
		window  = k.window[:0]
		tree    *handedTree
		offset  int64
		size    = m.unread
		run     = k.runSize()
		filters []Filter
	)
	for m.unread != 0 || len(m.ahead) != 0 {
		start := len(window)
		window = grow(window, int(min(m.left(), int64(run)))+maxBlock)
		var blocks []block
		for m.left() != 0 && (len(window)-start < run || k.takesTail(m.left())) {
			var err error
			if window, err = m.block(window); err != nil {
				return err
			}
			blocks = append(blocks, block{end: len(window) - start, last: m.left() == 0})
		}
		data := window[start:]
		segments := []segment{{end: len(data), offset: offset}}
		filters = filters[:0]
		switch k.search {
		case Named:
			f, ok, err := k.namedFilter(offset, offset+int64(len(data)), size)
			if err != nil {
				return err
			}
			if ok {
				filters = append(filters, f)
			}
		case Auto:
			filters = k.searchRun(filters, data, segments)
		}
		if len(filters) != 0 {
			if err := filterBlocks(data, blocks, filters, segments); err != nil {
				return err
			}
		}
		r := run50(window, start, offset, blocks, tree)
		r.handOn = k.parse.optimal && m.left() != 0 &&
			searchesTree(k.parse.reach+int(min(m.left(), int64(run))), k.parse.reach, &k.parse)
		var err error
		if tree, err = q.code(&r, write); err != nil {
			return err
		}
		offset += int64(len(data))
		window = keepTail(window, k.parse.reach)
	}
	k.window = window[:0]
	return nil
}

// run50 makes the run of the blocks of window from start, whose first byte is
// at offset in the stream.
func run50(window []byte, start int, offset int64, blocks []block, tree *handedTree) run {
	return run{combined: window, start: start, origin: offset - int64(start), blocks: blocks, handed: tree}
}

// searchRun adds the filters of a run to all. Each member in the run is searched
// on its own, in pieces.
func (k *Packer) searchRun(all []Filter, data []byte, segments []segment) []Filter {
	var pieces []segment
	for _, s := range segments {
		for at := s.start; at < s.end; at += searchPiece {
			pieces = append(pieces, segment{start: at, end: min(at+searchPiece, s.end), offset: s.offset + int64(at-s.start)})
		}
	}
	return k.filter.pieces(all, data, pieces, k.parse)
}

// packSolid codes the members as one stream. A run can hold many members.
func (k *Packer) packSolid(open func(int) (io.Reader, error), out Output) (err error) {
	q := k.runs()
	defer func() {
		if e := q.Close(); err == nil {
			err = e
		}
	}()
	left := int64(0)
	members := make([]*member, len(k.sizes))
	for i, n := range k.sizes {
		left += n
		members[i] = &member{index: i, unread: n, open: open}
	}
	var (
		window   = k.history
		tree     *handedTree
		offset   = int64(len(k.history))
		run      = k.runSize()
		next     int // The member that is read.
		done     int // The members before it went to out.
		packed   int64
		owners   []int
		blocks   []block
		segments []segment
		filters  []Filter
	)
	defer func() {
		if next < len(members) {
			members[next].close()
		}
	}()
	// Members without data go out with the first one after them.
	closeEmpty := func(end int) error {
		for ; done < end; done++ {
			if err := k.close(out, done, 0, true); err != nil {
				return err
			}
		}
		return nil
	}
	for left != 0 {
		start := len(window)
		window = grow(window, int(min(left, int64(run)))+maxBlock)
		owners, blocks, segments, filters = owners[:0], blocks[:0], segments[:0], filters[:0]
		for len(window)-start < run && left != 0 {
			m := members[next]
			if m.left() == 0 {
				next++
				continue
			}
			at := len(window) - start
			placed := k.sizes[next] - m.left()
			var err error
			if window, err = m.block(window); err != nil {
				return err
			}
			end := len(window) - start
			left -= int64(end - at)
			owners = append(owners, next)
			blocks = append(blocks, block{end: end, last: m.left() == 0})
			if n := len(segments); n != 0 && placed != 0 {
				segments[n-1].end = end
			} else {
				segments = append(segments, segment{start: at, end: end, offset: placed})
			}
		}
		data := window[start:]
		if k.search == Auto {
			if filters = k.searchRun(filters, data, segments); len(filters) != 0 {
				if err := filterBlocks(data, blocks, filters, segments); err != nil {
					return err
				}
			}
		}
		r := run50(window, start, offset, blocks, tree)
		offset += int64(len(data))
		if k.parse.optimal && left != 0 {
			history := int(min(offset, int64(k.parse.reach)))
			r.handOn = searchesTree(history+int(min(left, int64(run))), history, &k.parse)
		}
		// The run can be coded later than the next one is read.
		i, owners := 0, slices.Clone(owners)
		r.blocks = slices.Clone(blocks)
		var err error
		tree, err = q.code(&r, func(b []byte) error {
			owner, last := owners[i], r.blocks[i].last
			i++
			if err := closeEmpty(owner); err != nil {
				return err
			}
			packed += int64(len(b))
			if err := out.Write(owner, b); err != nil {
				return err
			}
			if last {
				// The members after it need its data, so it is never stored.
				if err := k.close(out, owner, packed, false); err != nil {
					return err
				}
				packed = 0
				done = owner + 1
			}
			return nil
		})
		if err != nil {
			return err
		}
		window = keepTail(window, k.parse.reach)
	}
	if err := q.Close(); err != nil {
		return err
	}
	return closeEmpty(len(members))
}

// grow makes room for n more bytes in b.
func grow(b []byte, n int) []byte {
	if cap(b)-len(b) >= n {
		return b
	}
	all := make([]byte, len(b), len(b)+n)
	copy(all, b)
	return all
}

// keepTail moves the last n bytes of b to its start.
func keepTail(b []byte, n int) []byte {
	if len(b) > n {
		b = b[:copy(b, b[len(b)-n:])]
	}
	return b
}

// member reads one member in blocks.
type member struct {
	index  int
	unread int64
	open   func(int) (io.Reader, error)
	src    io.Reader
	// ahead is the chunk that ended the last block. It starts the next one.
	ahead []byte
	split splitter
}

// left gives how many bytes are not in a block yet.
func (m *member) left() int64 {
	return m.unread + int64(len(m.ahead))
}

func (m *member) close() {
	if c, ok := m.src.(io.Closer); ok {
		_ = c.Close() // The data is read, and nothing was written.
	}
	m.src, m.ahead = nil, nil
}

// read fills b. After the last byte it checks that there is no more.
func (m *member) read(b []byte) error {
	if m.src == nil {
		src, err := m.open(m.index)
		if err != nil {
			return err
		}
		m.src = src
	}
	if err := readFull(m.src, b); err != nil {
		return err
	}
	m.unread -= int64(len(b))
	if m.unread != 0 {
		return nil
	}
	var one [1]byte
	switch n, err := io.ReadFull(m.src, one[:]); {
	case n != 0:
		return errChanged
	case !errors.Is(err, io.EOF):
		return err //nolint:wrapcheck // the error of the reader, as it is
	}
	if c, ok := m.src.(io.Closer); ok {
		_ = c.Close() // The data is read, and nothing was written.
	}
	m.src = nil
	return nil
}

func readFull(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errChanged
	}
	return err //nolint:wrapcheck // the error of the reader, as it is
}

// chunk adds the next chunk to b.
func (m *member) chunk(b []byte) ([]byte, error) {
	n := int(min(m.unread, blockSize))
	b = grow(b, n)
	at := len(b)
	b = b[:at+n]
	return b, m.read(b[at:])
}

// block adds the next block to b.
func (m *member) block(b []byte) ([]byte, error) {
	at := len(b)
	var err error
	if len(m.ahead) != 0 {
		b = append(b, m.ahead...)
		m.ahead = m.ahead[:0]
	} else if b, err = m.chunk(b); err != nil {
		return nil, err
	}
	m.split.reset()
	counts := match.Counts(b[at:])
	m.split.add(&counts, len(b)-at)
	for m.unread != 0 {
		if m.ahead, err = m.chunk(m.ahead[:0]); err != nil {
			return nil, err
		}
		if !m.split.extend(m.ahead) {
			break
		}
		b = append(b, m.ahead...)
		m.ahead = m.ahead[:0]
	}
	return b, nil
}

const (
	// samples is the number of the samples of looksPacked.
	samples = 16
	// leastProbe is the size of the smallest member that is judged by them.
	leastProbe = 1 << 20
	// leastSaving is what the samples must save, in parts of 1000.
	leastSaving = 5
)

// looksPacked tells whether samples of a member show that it is not worth
// packing.
func (k *Packer) looksPacked(i int, size int64, open func(int) (io.Reader, error)) (bool, error) {
	if size < leastProbe {
		return false, nil
	}
	src, err := open(i)
	if err != nil {
		return false, err
	}
	if c, ok := src.(io.Closer); ok {
		defer func() { _ = c.Close() }() // It is only read.
	}
	n := min(blockSize, size/(2*samples))
	part := size / samples
	if k.probe == nil {
		p := levels[2]
		p.reach = blockSize
		k.probe = newCoder(k.v7, p)
	}
	k.probe.reach = int(n)
	sample := make([]byte, n)
	at, saved := int64(0), int64(0)
	for i := range int64(samples) {
		start := i*part + (part-n)/2
		if s, ok := src.(io.Seeker); ok {
			_, err = s.Seek(start, io.SeekStart)
		} else if _, err = io.CopyN(io.Discard, src, start-at); errors.Is(err, io.EOF) {
			err = errChanged
		}
		if err != nil {
			return false, err
		}
		if err := readFull(src, sample); err != nil {
			return false, err
		}
		at = start + n
		saved += max(n-int64(len(k.probe.whole(sample, splitBlocks(sample, true)))), 0)
		if saved*1000 >= n*samples*leastSaving {
			return false, nil
		}
	}
	return true, nil
}
