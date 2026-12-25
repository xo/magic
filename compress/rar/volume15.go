// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates src/rar15_40/write/volumes.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74), and changes it: it locks
// volumes (D75).

package rar

import (
	"hash/crc32"
	"io"

	"github.com/xo/magic/compress/rar/internal/pack"
)

// errBoundary15 reports volumes that are too small for RAR 1.5 and 2.0.
var errBoundary15 = fault(ErrOption, "the volumes are too small for the end of one file and the start of the next")

// volumes15 cuts the members into volumes.
type volumes15 struct {
	*archive15
	max  int64 // The most bytes in the volume.
	most int64 // The most bytes in the largest volume.
	// reserves is the room to leave after the last byte of each member. RAR 1.5
	// and 2.0 have no end header, so a reader goes to the next volume only if
	// the last member goes on there. The member after it, if it has data, must
	// then start in the same volume.
	reserves []int64

	number int
	began  int            // The volume that the last member started in.
	out    io.WriteCloser // nil between two volumes.
	used   int64
	tail   int64  // The size of what comes after the files.
	sum    uint32 // The CRC32 of the volume so far.
	parts  int
	ends   bool // The last part ends its member.

	trial trial15
}

// trial15 follows a large member until it fills its first volume. rars writes
// it there as it is packed. If it does not get smaller, rars stores it, but
// only as long as it has not filled the volume.
type trial15 struct {
	member    int
	room      int64 // The room for the data in the first volume.
	placed    int64 // The bytes there.
	held      int64 // The bytes that wait until the member is judged.
	pending   int64 // The bytes that wait for a whole block of the cipher.
	block     int64 // The bytes of the last call.
	committed bool
}

// writeVolumes writes an archive in volumes.
func (a *archive15) writeVolumes() (err error) {
	if len(a.entries) == 0 {
		return fault(ErrOption, "an archive in volumes needs a file")
	}
	v := &volumes15{archive15: a, most: a.largestVolume(), trial: trial15{member: -1}}
	a.volume = func() (now, began int) { return v.number, v.began }
	if err := v.reserve(); err != nil {
		return err
	}
	defer func() {
		if v.out == nil {
			return
		}
		if e := v.out.Close(); err == nil {
			err = e
		}
	}()
	var failed error
	a.judge = func(i int, packed, block, coded int64) bool {
		if failed != nil {
			return false
		}
		var on bool
		on, failed = v.goesOn(i, packed, block, coded)
		return on
	}
	a.emit = func(i int, m *record15, data io.ReaderAt) error {
		if failed != nil {
			return failed
		}
		reserve := int64(0)
		if i >= 0 {
			reserve = v.reserves[i]
		}
		return v.write(m, data, reserve)
	}
	a.block = v.writeBlock
	if err := a.pack(); err != nil {
		return err
	}
	return v.finish(false)
}

// reserve finds the room to leave after each member. An empty member has no
// data that can go on, so its header counts too.
func (v *volumes15) reserve() error {
	v.reserves = make([]int64, len(v.entries))
	if v.opts.Format >= RAR29 {
		return nil
	}
	for i := len(v.entries) - 2; i >= 0; i-- {
		next := v.entries[i+1]
		h, size := &record15{
			name: next.name, format: v.opts.Format, unpacked: next.size, packed: next.size + 64,
		}, next.size
		if next.raw() {
			h, size = next.copied.k15, next.copied.size
		}
		b, err := h.image()
		if err != nil {
			return err
		}
		v.reserves[i] = int64(len(b)) + 1
		if size == 0 {
			v.reserves[i] = int64(len(b)) + v.reserves[i+1]
		}
	}
	return nil
}

// headerSize gives the size of the header of every part of a member, and makes
// it so.
func (v *volumes15) headerSize(m *record15, packed int64) (int64, error) {
	h := *m
	h.packed = min(packed, v.most)
	b, err := v.crypt.sealRecord(&h)
	if err != nil {
		return 0, err
	}
	m.large = m.large || h.packed > 1<<32-1
	return int64(len(b)), nil
}

// goesOn tells whether a large member is packed on.
func (v *volumes15) goesOn(i int, packed, block, coded int64) (bool, error) {
	t := &v.trial
	size := v.entries[i].size
	if t.member != i {
		header, err := v.headerSize(v.record(i, pack.Result{}), size)
		if err != nil {
			return false, err
		}
		if err := v.makeRoom(header, true); err != nil {
			return false, err
		}
		*t = trial15{member: i, room: v.max - v.used - v.tail - header}
	}
	t.take(v.sealed(v.entries[i]))
	t.block = block
	switch {
	case t.committed:
		return true, nil
	case packed+block >= size:
		return false, nil
	case coded == 0 || t.held+block+2*cipherBlock <= t.room-t.placed:
		// Before the first byte of the member is coded, nothing can judge it.
		return true, nil
	}
	t.committed = packed+block <= coded+coded/v.opts.Format.packFormat().CommitGrowth()
	return t.committed, nil
}

// take counts the bytes of the last call.
func (t *trial15) take(sealed bool) {
	n := t.block
	if sealed {
		t.pending += n
		n = t.pending &^ (cipherBlock - 1)
		t.pending -= n
	}
	if t.held > 0 || t.room-t.placed < n {
		t.held += n
	} else {
		t.placed += n
	}
}

// makeRoom goes to a volume with room for a header, and for data after it if
// the member has some.
func (v *volumes15) makeRoom(header int64, data bool) error {
	for {
		if v.out == nil {
			if err := v.start(); err != nil {
				return err
			}
		}
		room := v.max - v.used - v.tail - header
		if room > 0 || room == 0 && !data {
			return nil
		}
		switch {
		case v.parts == 0:
			return errSmallVolume
		case v.ends && v.opts.Format < RAR29:
			return errBoundary15
		}
		if err := v.finish(true); err != nil {
			return err
		}
	}
}

// write cuts a member into as many volumes as it takes.
func (v *volumes15) write(m *record15, data io.ReaderAt, reserve int64) error {
	size, crc, flags := m.packed, m.crc, m.flags
	header, err := v.headerSize(m, size)
	if err != nil {
		return err
	}
	for at := int64(0); ; {
		left := size - at
		if err := v.makeRoom(header, left > 0); err != nil {
			return err
		}
		room := v.max - v.used - v.tail - header
		n := min(left, room)
		if left > 0 && left <= room && room-left < reserve {
			// The last byte goes on in the next volume.
			if n--; n == 0 && v.parts == 0 {
				return errBoundary15
			}
		}
		m.packed, m.flags, m.crc = n, flags, crc
		// A part can be empty, but then it is the first one.
		if at > 0 || flags&file15SplitBefore != 0 {
			m.flags |= file15SplitBefore
		} else {
			v.began = v.number
		}
		part := io.NewSectionReader(data, at, n)
		sum := crc32.NewIEEE()
		if _, err := io.Copy(sum, part); err != nil {
			return err //nolint:wrapcheck // the error of the reader, as it is
		}
		if n < left {
			m.flags |= file15SplitAfter
			m.crc = sum.Sum32()
		}
		b, err := v.crypt.sealRecord(m)
		if err != nil {
			return err
		}
		if err := v.put(b); err != nil {
			return err
		}
		if _, err := part.Seek(0, io.SeekStart); err != nil {
			return err //nolint:wrapcheck // a seek to the start does not fail
		}
		if _, err := io.Copy(putter{v}, part); err != nil {
			return err //nolint:wrapcheck // the error of the reader, as it is
		}
		v.parts++
		v.ends = n == left
		if v.ends {
			return nil
		}
		at += n
		flags |= file15SplitBefore
		if err := v.finish(true); err != nil {
			return err
		}
	}
}

// put writes bytes to the volume, and counts them.
func (v *volumes15) put(b []byte) error {
	_, err := v.out.Write(b)
	v.used += int64(len(b))
	v.sum = crc32.Update(v.sum, crc32.IEEETable, b)
	return err //nolint:wrapcheck // the error of the reader or the output, as it is
}

// putter makes a writer of put.
type putter struct{ v *volumes15 }

func (p putter) Write(b []byte) (int, error) {
	if err := p.v.put(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// trailer gives what comes after the files of the volume. In a later volume,
// that includes the producer block, because the rest of a split file must come
// first there.
func (v *volumes15) trailer(more bool) ([]byte, error) {
	var b []byte //nolint:prealloc // many volumes have no more than this
	if v.number > 0 {
		var err error
		if b, err = v.producerBlock(); err != nil {
			return nil, err
		}
	}
	if v.opts.Format < RAR29 {
		return b, nil
	}
	end, err := v.crypt.seal(volumeEnd15(v.number, more, crc32.Update(v.sum, crc32.IEEETable, b)))
	return append(b, end...), err
}

// start opens the next volume.
func (v *volumes15) start() error {
	flags := v.mainFlags() | main15Volume
	if v.opts.PartNames {
		flags |= main15NewNames
	}
	if v.number == 0 {
		flags |= main15FirstVolume
	}
	head := append([]byte(sig15), mainHeader15(flags)...)
	if v.number == 0 {
		lead, err := v.lead()
		if err != nil {
			return err
		}
		head = append(head, lead...)
	}
	v.used, v.sum, v.parts, v.ends = 0, 0, 0, false
	if v.number == 0 {
		v.sum = crc32.ChecksumIEEE(v.opts.SFX) // The program before the archive counts.
	}
	tail, err := v.trailer(false)
	if err != nil {
		return err
	}
	v.tail = int64(len(tail))
	v.max = v.volumeSize(v.number)
	if v.out, err = v.volumes(v.number); err != nil {
		return err
	}
	return v.put(head)
}

// finish closes the volume. More tells that another one follows.
func (v *volumes15) finish(more bool) error {
	b, err := v.trailer(more)
	if err != nil {
		return err
	}
	if _, err := v.out.Write(b); err != nil {
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	out := v.out
	v.out = nil
	v.number++
	return out.Close() //nolint:wrapcheck // the error of the output, as it is
}
