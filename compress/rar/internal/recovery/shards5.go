// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the repair of src/recovery/rar5/implementation.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: it finds shards that moved, as the rar of RARLAB does (D76).

package recovery

import (
	"fmt"
	"io"
)

// Shards is the data shards of a recovery record of RAR 5 in an archive.
type Shards struct {
	Pieces

	rec *Record
}

// Locate looks for the data shards of the record in an archive of size bytes.
// The first protected byte is at base, unless bytes went missing or came in
// between. Then the shards after that place are elsewhere, and Locate finds them
// by their checksums. It does so only if the record is not enough to make every
// damaged shard, or if nothing is in its place.
func (rec *Record) Locate(archive io.ReaderAt, size, base int64) (*Shards, error) {
	p := rec.Plan
	if err := admitSolve(p.DataShards, 0, p.GroupSize, 0, min(p.GroupSize, rec.Protected), rec.limit); err != nil {
		return nil, err
	}
	s := &Shards{rec: rec, Pieces: Pieces{
		Size: rec.Protected, archive: archive, total: size, base: base, unit: p.GroupSize, at: make([]int64, p.DataShards),
	}}
	buf := make([]byte, bufferSize)
	states := rec.chunks[0].states
	for i := range p.DataShards {
		s.at[i] = lost
		start := base + i*p.GroupSize
		if end := start + rec.length(i); end <= size {
			var state uint64
			err := each(archive, start, end, buf, func(b []byte) { state = UpdateState64(state, b) })
			if err != nil {
				return nil, err
			}
			if state == states[i] {
				s.at[i] = start
			}
		}
		if s.at[i] == lost {
			s.Damaged++
		}
	}
	if s.Damaged > rec.Available() || s.Damaged == p.DataShards {
		if err := s.search(); err != nil {
			return nil, err
		}
		if s.Moved > 0 {
			s.guess()
		}
	}
	return s, nil
}

// length gives the bytes of a shard that its checksum covers. If one shard holds
// an odd number of protected bytes, RAR fills its last word with the byte that
// follows them, so the last shard can go past them.
func (rec *Record) length(i int64) int64 {
	if i == rec.Plan.DataShards-1 {
		return max(rec.kept(i), min(rec.chunks[0].last, rec.Plan.GroupSize))
	}
	return rec.kept(i)
}

// kept gives the protected bytes of a shard.
func (rec *Record) kept(i int64) int64 {
	return max(min(rec.Plan.GroupSize, rec.Protected-i*rec.Plan.GroupSize), 0)
}

// search looks for the damaged shards at every offset.
func (s *Shards) search() error {
	last := s.rec.Plan.DataShards - 1
	full := make([]int64, 0, s.Damaged)
	for i, at := range s.at {
		if at == lost && int64(i) != last {
			full = append(full, int64(i))
		}
	}
	if s.at[last] != lost {
		return s.roll(full, s.rec.Plan.GroupSize)
	}
	if n := s.rec.length(last); n != s.rec.Plan.GroupSize {
		if err := s.roll([]int64{last}, n); err != nil {
			return err
		}
	} else {
		full = append(full, last)
	}
	return s.roll(full, s.rec.Plan.GroupSize)
}

// roll looks for shards that all have width bytes. It rolls their CRC-64 over
// the archive: a new byte comes in, and the one before the shard goes out.
func (s *Shards) roll(shards []int64, width int64) error {
	// The parity of a single shard is a copy of it, so the search stops at the
	// record. One byte of the header can be part of the last shard.
	total := min(s.rec.Start, s.total)
	if len(shards) == 0 || width == 0 || width > total {
		return nil
	}
	states := s.rec.chunks[0].states
	wanted := make(map[uint64][]int64, len(shards))
	// A bit for the low half of each wanted state saves most lookups.
	var likely [1 << 16 / 64]uint64
	for _, i := range shards {
		wanted[states[i]] = append(wanted[states[i]], i)
		likely[uint16(states[i])/64] |= 1 << (states[i] % 64)
	}
	var out [256]uint64
	for b := range out {
		out[b] = shift64(ecma[b], width)
	}
	in, old := make([]byte, bufferSize), make([]byte, bufferSize)
	var state uint64
	for at := int64(0); at < total && len(wanted) > 0; at += bufferSize {
		in := in[:min(bufferSize, total-at)]
		if err := readAt(s.archive, in, at); err != nil {
			return err
		}
		// The bytes that go out, with zeros before the archive.
		old := old[:len(in)]
		clear(old)
		if from := max(width-at, 0); from < int64(len(old)) {
			if err := readAt(s.archive, old[from:], at+from-width); err != nil {
				return err
			}
		}
		for i, b := range in {
			state = ecma[byte(state)^b] ^ state>>8 ^ out[old[i]]
			if likely[uint16(state)/64]>>(state%64)&1 == 0 {
				continue
			}
			start := at + int64(i) + 1 - width
			if found := wanted[state]; found != nil && start >= 0 {
				for _, shard := range found {
					s.place(shard, start)
				}
				delete(wanted, state)
			}
		}
	}
	return nil
}

// Solve makes the shards that are not there. The function create gives the
// storage for them, of some size. Solve fails with ErrDamage if there are fewer
// good chunks than shards to make, and with ErrChecksum if the parity does not
// give what the record wants.
func (s *Shards) Solve(create func(size int64) (Storage, error)) error {
	var missing []int
	var output int64
	for i, at := range s.at {
		if at < 0 {
			missing = append(missing, i)
			output += (s.rec.kept(int64(i)) + 1) &^ 1
		}
	}
	if len(missing) == 0 {
		return nil
	}
	rec, p := s.rec, s.rec.Plan
	if int64(len(missing)) > rec.Available() {
		return fmt.Errorf("%w: %d damaged shards and %d good chunks", ErrDamage, len(missing), rec.Available())
	}
	scratch := min(p.GroupSize, rec.Protected)
	if err := admitSolve(p.DataShards, int64(len(missing)), p.GroupSize, output, scratch, rec.limit); err != nil {
		return err
	}
	made, err := create(int64(len(missing)) * p.GroupSize)
	if err != nil {
		return err
	}
	volumes := make([]Volume, p.DataShards)
	for i, at := range s.at {
		if at >= 0 {
			volumes[i] = section(s.archive, at, rec.length(int64(i)))
		}
	}
	rows, parity := make([]int, len(missing)), make([]Volume, len(missing))
	slots := make(map[int64]int64, len(missing))
	for i, shard := range missing {
		c := rec.chunks[i]
		rows[i], parity[i] = c.index, section(rec.r, c.offset+p.HeaderSize, p.GroupSize)
		slots[int64(shard)] = int64(i) * p.GroupSize
	}
	states := make([]uint64, len(missing))
	err = solve(volumes, missing, rows, parity, p.GroupSize, func(i int, column int64, b []byte) error {
		if n := rec.length(int64(missing[i])) - column; n > 0 {
			states[i] = UpdateState64(states[i], b[:min(n, int64(len(b)))])
		}
		_, err := made.WriteAt(b, int64(i)*p.GroupSize+column)
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	})
	if err != nil {
		return err
	}
	for i, shard := range missing {
		if states[i] != rec.chunks[0].states[shard] {
			return fmt.Errorf("%w: data shard %d", ErrChecksum, shard)
		}
	}
	s.made, s.slots, s.Solved = made, slots, int64(len(missing))
	return nil
}
