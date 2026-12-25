// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates the volume writer of src/rar50/write/engine.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: it locks volumes and takes larger recovery records (D75). It also
// writes a comment, the names of the volumes and the quick-open records, and
// takes a size for each volume (D76).

package rar

import (
	"hash/crc32"
	"io"
	"math"
	"slices"
	"unicode/utf8"

	"github.com/xo/magic/compress/rar/internal/blake2sp"
)

// errSmallVolume reports a volume that cannot hold even one byte of a file.
var errSmallVolume = fault(ErrOption, "the volumes are too small for the headers")

// cut is a part of a member.
type cut struct {
	member *member50
	data   io.ReaderAt // From the start of the member.
	size   int64       // The size of the member.

	start, n int64
	before   bool // The member started in an earlier volume.
	at       int64
	listed   int // The headers in the quick-open record before this part.
}

// volumes50 cuts the members into volumes.
//
// Below about 200 KiB, a recovery record over a shorter body can be the longer
// one. A member can then end where the volume would be too long, and the members
// after it bring the volume back to its size. The parts since the volume last
// fitted are the tail. If the volume closes before it fits again, the tail is
// cut once more.
type volumes50 struct {
	*archive50
	max      int64 // The most bytes in the volume.
	producer []byte

	number int
	began  int // The volume that the last member started in.
	out    io.WriteCloser
	body   *body50 // nil between two volumes.
	layout *layout50
	fixed  int64 // The size of the signature, the encryption header and the end header.
	last   int64 // The size of the producer block, if it goes after the files.
	budget int64 // The most bytes in the body, or -1 before that is known.
	parts  int
	full   bool // A member goes on in the next volume, so nothing can follow it.

	listed []span // The headers for the quick-open record.
	quick  int64  // The size of the record of them.

	tail      []cut
	recutting bool
}

// writeVolumes writes an archive in volumes.
func (a *archive50) writeVolumes() (err error) {
	if len(a.entries) == 0 {
		return fault(ErrOption, "an archive in volumes needs a file")
	}
	v := &volumes50{archive50: a}
	a.volume = func() (now, began int) { return v.number, v.began }
	defer func() {
		if e := v.abandon(); err == nil {
			err = e
		}
	}()
	a.emit = func(m *member50, p payload50) error {
		if err := v.write(cut{member: m, data: p.data, size: p.size}); err != nil {
			return err
		}
		for _, c := range m.trail() {
			if err := v.write(c); err != nil {
				return err
			}
		}
		return nil
	}
	if err := a.pack(); err != nil {
		return err
	}
	if len(v.tail) != 0 {
		if err := v.recut(); err != nil {
			return err
		}
	}
	return v.finish(false)
}

// abandon closes what is open after an error.
func (v *volumes50) abandon() error {
	var err error
	if v.body != nil && v.body.spool != nil {
		err = v.body.spool.Close()
	}
	v.body = nil
	if v.out != nil {
		if e := v.out.Close(); err == nil {
			err = e
		}
		v.out = nil
	}
	return err
}

// write cuts the rest of a member into as many volumes as it takes.
func (v *volumes50) write(c cut) error {
	for {
		if v.body == nil {
			if err := v.start(); err != nil {
				return err
			}
		}
		var header int64
		var ok bool
		if c.n, header, ok = v.measure(&c); !ok {
			// The volume closes only now, because its end header tells whether
			// another one follows.
			err := errSmallVolume
			if len(v.tail) != 0 {
				err = v.recut()
			} else if v.parts > 0 {
				err = v.finish(true)
			}
			if err != nil {
				return err
			}
			continue
		}
		after := c.start+c.n < c.size
		past := len(v.tail) != 0 || v.opts.Recovery > 0 && !v.fitsPart(header, c.n)
		if err := v.put(&c, after); err != nil {
			return err
		}
		if past {
			v.tail = append(v.tail, c)
			if v.fits(v.used(), v.quick) {
				v.tail = v.tail[:0]
			}
		}
		if !c.before {
			v.began = v.number
		}
		v.parts++
		v.full = after
		c.start += c.n
		c.before = true
		if c.start >= c.size {
			return nil
		}
	}
}

// put writes a part to the body of the volume.
func (v *volumes50) put(c *cut, after bool) error {
	var sums *fragmentSums
	data := io.NewSectionReader(c.data, c.start, c.n)
	if after {
		crc := crc32.NewIEEE()
		w := io.Writer(crc)
		var sum *blake2sp.Hash
		if c.member.sum != nil {
			sum = blake2sp.New()
			w = io.MultiWriter(crc, sum)
		}
		if _, err := io.Copy(w, data); err != nil {
			return err //nolint:wrapcheck // the error of the reader, as it is
		}
		sums = &fragmentSums{crc: crc.Sum32()}
		if sum != nil {
			sums.sum = sum.Sum(nil)
		}
		if _, err := data.Seek(0, io.SeekStart); err != nil {
			return err //nolint:wrapcheck // a seek to the start does not fail
		}
	}
	h := c.header(c.n, sums)
	if after {
		h.flags |= hfl50SplitAfter
	}
	b, err := v.crypt.seal(h)
	if err != nil {
		return err
	}
	c.at, c.listed = v.body.size, len(v.listed)
	if v.lists(c.n) {
		v.listed = append(v.listed, span{c.at, len(b)})
		v.quick += v.quickRecord(int64(len(b)))
	}
	if _, err := v.body.Write(b); err != nil {
		return err
	}
	_, err = io.Copy(v.body, data)
	return err //nolint:wrapcheck // the error of the reader, as it is
}

// header makes the header of a part of n bytes.
func (c *cut) header(n int64, sums *fragmentSums) *header50 {
	h := c.member.header(n, sums)
	if c.before {
		h.flags |= hfl50SplitBefore
	}
	return h
}

// recut takes the tail out of the volume, and cuts each of its parts to fit.
func (v *volumes50) recut() error {
	tail := v.tail
	v.tail = nil
	at := tail[0].at
	held := make([]byte, v.body.size-at)
	if _, err := v.body.spool.ReadAt(held, at); err != nil {
		return err
	}
	v.body.spool.truncate(at)
	v.body.size = at
	for _, s := range v.listed[tail[0].listed:] {
		v.quick -= v.quickRecord(int64(s.size))
	}
	v.listed = v.listed[:tail[0].listed]
	v.parts -= len(tail)
	v.recutting = true
	defer func() { v.recutting = false }()
	for _, c := range tail {
		// The part ended its member. Only its own bytes are still there.
		from := c.at - at + v.crypt.length(c.header(c.n, nil))
		c.data = heldBytes{b: held[from : from+c.n], start: c.start}
		if err := v.write(c); err != nil {
			return err
		}
	}
	return nil
}

// heldBytes reads the end of a member, from start on.
type heldBytes struct {
	b     []byte
	start int64
}

func (h heldBytes) ReadAt(p []byte, off int64) (int, error) {
	off -= h.start
	if off < 0 || off >= int64(len(h.b)) {
		return 0, io.EOF
	}
	n := copy(p, h.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// used gives how much of the budget is gone.
func (v *volumes50) used() int64 {
	return v.body.size + v.last
}

// measure finds the longest next part of a member that fits, and the size of
// its header. It gives false if not even one byte fits. A member without data
// still needs room for its header.
func (v *volumes50) measure(c *cut) (n, header int64, ok bool) {
	if v.full {
		return 0, 0, false
	}
	length := func(n int64) int64 { return v.crypt.length(c.header(n, nil)) }
	rest := c.size - c.start
	if header = length(rest); v.fitsPart(header, rest) {
		return rest, header, true
	}
	if v.opts.QuickOpen {
		// The budget depends on the record of this part.
		v.budget = -1
	}
	quick := v.quick
	if v.lists(rest) {
		quick += v.quickRecord(header)
	}
	room := max(v.bodyBudget(quick)-v.used(), 0)
	n = min(rest, room)
	if header = length(n); header+n > room {
		// A shorter part never has a longer header.
		n = max(room-header, 0)
	}
	if n == 0 && rest > 0 {
		return 0, 0, false
	}
	header = length(n)
	// A part that ends its member can go past what fits, into the tail. Any
	// other part is the last one in the volume, and must fit.
	if n < rest || v.recutting {
		for !v.fitsPart(header, n) {
			if n == 0 {
				return 0, 0, false
			}
			n--
			header = length(n)
		}
	}
	return n, header, header+n <= room
}

// quickRecord gives the size of the record of a header in the quick-open block.
// It does not depend on the place of the header.
func (v *volumes50) quickRecord(header int64) int64 {
	n := 1 + int64(v.quickWidth()) + int64(vintWidth(uint64(header))) + header
	return 4 + int64(vintWidth(uint64(n))) + n
}

// quickWidth gives the bytes of a place in the volume.
func (v *volumes50) quickWidth() int {
	return vintWidth(uint64(v.max))
}

// fitsPart tells whether the volume can hold one more part.
func (v *volumes50) fitsPart(header, n int64) bool {
	quick := v.quick
	if v.lists(n) {
		quick += v.quickRecord(header)
	}
	return v.fits(v.used()+header+n, quick)
}

// setQuick sets the size of the quick-open record. An empty one is left out.
func (v *volumes50) setQuick(size int64) {
	v.layout.quickOpen = size
	if size == 0 {
		v.layout.quickOpen = -1
	}
}

// overhead gives the bytes that a volume adds to a body, with a quick-open
// record of some size.
func (v *volumes50) overhead(body, quick int64) int64 {
	v.setQuick(quick)
	s := v.layout.settle(body)
	n := v.fixed + s.record - int64(len(v.head)) - body
	if v.opts.Recovery > 0 {
		record, ok := v.layout.recoverySize(s.record)
		if !ok {
			return math.MaxInt64 / 2 // Nothing fits.
		}
		n += record
	}
	return n
}

// fits tells whether a volume can hold a body and a quick-open record of some
// sizes.
func (v *volumes50) fits(body, quick int64) bool {
	return v.overhead(body, quick)+body <= v.max
}

// bodyBudget gives a size of a body that fits, where one byte more does not.
// With a recovery record, some shorter bodies may not fit.
func (v *volumes50) bodyBudget(quick int64) int64 {
	if v.budget >= 0 {
		return v.budget
	}
	v.budget = 0
	least := max(v.max-v.overhead(max(v.max-v.fixed, 0), quick), 0)
	// The recovery record grows in steps, and can be larger for a shorter body,
	// so the first guess can be too large. rars then fails.
	for least > 0 && !v.fits(least, quick) {
		least = max(least-max(v.overhead(least, quick)+least-v.max, 1), 0)
	}
	if v.fits(least, quick) {
		most := max(v.max-v.overhead(0, quick), 0) + 1
		for most-least > 1 {
			if mid := least + (most-least)/2; v.fits(mid, quick) {
				least = mid
			} else {
				most = mid
			}
		}
		v.budget = least
	}
	return v.budget
}

// start opens the next volume.
func (v *volumes50) start() error {
	s := producerBlock()
	b, err := v.crypt.seal(s.header)
	if err != nil {
		return err
	}
	v.producer = slices.Concat(b, s.data)
	flags := v.mainFlags() | main50Volume
	if v.number > 0 {
		// RAR leaves the number out of the first volume.
		flags |= main50VolumeNumber
	}
	v.layout = &layout50{
		crypt: v.crypt, head: v.head, flags: flags, volume: v.number, recovery: v.opts.Recovery, quickOpen: -1,
	}
	name := ""
	if v.opts.VolumeName != nil {
		name = v.opts.VolumeName(v.number)
		if !utf8.ValidString(name) {
			return fault(ErrOption, "the name of a volume is not UTF-8")
		}
	}
	v.layout.metadata = v.metadata(name)
	if v.number == 0 {
		v.layout.sfx = v.opts.SFX
	}
	v.max = v.volumeSize(v.number)
	end := &header50{kind: head50End, specific: appendVint(nil, end50NextVolume)}
	v.fixed = int64(len(v.head)) + v.crypt.length(end)
	v.budget, v.parts, v.full, v.last = -1, 0, false, 0
	v.listed, v.quick = v.listed[:0], 0

	if v.out, err = v.volumes(v.number); err != nil {
		return err
	}
	v.body = &body50{w: v.out}
	if v.opts.Recovery > 0 || v.opts.QuickOpen {
		v.body.spool = &spool{s: v.store}
		v.body.w = v.body.spool
	} else {
		head, err := v.sealHead(v.layout.settle(0))
		if err != nil {
			return err
		}
		if _, err := v.out.Write(head); err != nil {
			return err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
	}
	if v.number > 0 || v.crypt.sealed() && v.opts.QuickOpen {
		// The rest of a split member comes first in a later volume. UnRAR reads
		// encrypted headers from the quick-open record only if a file comes
		// right after the main header.
		v.last = int64(len(v.producer))
	} else if _, err := v.body.Write(v.producer); err != nil {
		return err
	}
	if v.number > 0 || v.opts.Comment == "" {
		return nil
	}
	// The comment of the archive is only in the first volume, as rar has it.
	if s, err = v.commentBlock(v.opts.Comment); err != nil {
		return err
	}
	if b, err = v.crypt.seal(s.header); err != nil {
		return err
	}
	_, err = v.body.Write(append(b, s.data...))
	return err
}

// finish closes the volume. More tells that another one follows.
func (v *volumes50) finish(more bool) error {
	if v.last > 0 {
		if _, err := v.body.Write(v.producer); err != nil {
			return err
		}
	}
	if v.body.spool != nil {
		end := v.body.size
		if len(v.listed) != 0 {
			if _, err := v.writeQuickOpen(v.body, v.listed, v.quickWidth()); err != nil {
				return err
			}
		}
		v.setQuick(v.quick)
		head, err := v.sealHead(v.layout.settle(end))
		if err != nil {
			return err
		}
		if v.opts.Recovery > 0 {
			if err := v.writeRecovery(v.layout, head, v.body); err != nil {
				return err
			}
		}
		if _, err := v.out.Write(head); err != nil {
			return err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
		if err := v.body.spool.writeTo(v.out, 0, v.body.size); err != nil {
			return err
		}
		if err := v.body.spool.Close(); err != nil {
			return err
		}
	}
	v.body = nil
	flags := uint64(0)
	if more {
		flags = end50NextVolume
	}
	if err := v.writeEnd(v.out, flags); err != nil {
		return err
	}
	out := v.out
	v.out = nil
	v.number++
	return out.Close() //nolint:wrapcheck // the error of the output, as it is
}
