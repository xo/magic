// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This package translates src/recovery of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: rars holds an archive
// or a volume set in memory, and this package reads both in stripes.

// Package recovery makes the recovery data of RAR archives, and repairs with
// it: the recovery records inside an archive of RAR 2.0 to 5, and the recovery
// volumes, which are .rev files, of RAR 3 to 5.
//
// Everything reads through io.ReaderAt. An encoder holds a bounded part of its
// input. A repair of an archive also holds the parts that it repaired, which
// are never more than the recovery data in the archive.
package recovery

import (
	"errors"
	"fmt"
	"hash/crc64"
	"io"
	"slices"

	"github.com/xo/magic/compress/rar/internal/reedsolomon"
)

var (
	// ErrChunk reports a RAR 5 recovery record without a good chunk, or with
	// chunks that do not agree.
	ErrChunk = errors.New("RAR 5 recovery chunk is invalid")
	// ErrPlan reports a recovery record that the fields of the format cannot
	// describe.
	ErrPlan = errors.New("RAR 5 recovery plan overflows")
	// ErrPrefix reports more protected bytes than the record has room for.
	ErrPrefix = errors.New("RAR 5 recovery prefix exceeds planned shard capacity")
	// ErrDamage reports more damage than the recovery data can repair.
	ErrDamage = errors.New("recovery data cannot repair this much damage")
	// ErrShards reports a number of shards out of range.
	ErrShards = errors.New("recovery shard count is invalid")
	// ErrShardSize reports shards with sizes that do not fit together.
	ErrShardSize = errors.New("recovery shard sizes differ or are odd")
	// ErrDuplicate reports the same recovery shard twice.
	ErrDuplicate = errors.New("recovery shard is there twice")
	// ErrWorkspace reports a repair that would need far more memory than the
	// size of its input explains.
	ErrWorkspace = errors.New("recovery repair needs too much memory")
	// ErrPercent reports a size of a recovery record out of range.
	ErrPercent = errors.New("recovery percentage is out of range")
	// ErrScratch reports parity over the memory limit without a scratch file.
	ErrScratch = errors.New("recovery parity exceeds the memory limit, and there is no scratch storage")
	// ErrRecord reports a recovery record of RAR 2.0 to 4.x with fields that do
	// not fit together.
	ErrRecord = errors.New("recovery record is invalid")
	// ErrRecordSize reports a protected size that the record cannot hold.
	ErrRecordSize = errors.New("recovery record would be too large")
	// ErrVolume reports a recovery volume with a damaged or unknown header, or
	// that is not of the same set as the others.
	ErrVolume = errors.New("recovery volume is invalid")
	// ErrChecksum reports data that does not have its checksum, after a repair
	// or in a recovery volume.
	ErrChecksum = errors.New("recovery checksum does not match")
	// ErrDisagree reports a RAR 3 volume set with damage that no one volume
	// explains.
	ErrDisagree = errors.New("volumes and recovery volumes do not match, and it is not clear which is damaged")
)

// DefaultMemory is the memory limit of an encoder that names none.
const DefaultMemory = 64 << 20

// bufferSize is the most that one read takes.
const bufferSize = 64 << 10

// Storage holds data that is written and read back at any offset. A file is
// one, and so is Memory.
type Storage interface {
	io.ReaderAt
	io.WriterAt
}

// Memory is a Storage in memory. The zero value is empty and ready.
type Memory struct {
	data []byte
}

// Bytes gives what was written.
func (m *Memory) Bytes() []byte { return m.data }

// ReadAt reads what was written.
func (m *Memory) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off > int64(len(m.data)) {
		return 0, io.EOF
	}
	n := copy(p, m.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// WriteAt writes p at off, and fills a gap before it with zeros.
func (m *Memory) WriteAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	if off < 0 || end != int64(int(end)) {
		return 0, fmt.Errorf("writing %d bytes at %d: offset out of range", len(p), off)
	}
	if grow := int(end) - len(m.data); grow > 0 {
		old := len(m.data)
		m.data = slices.Grow(m.data, grow)[:end]
		clear(m.data[old:])
	}
	return copy(m.data[off:], p), nil
}

// Patch is bytes that take the place of damaged ones.
type Patch struct {
	Offset int64
	Data   []byte
}

// Patched reads r with patches in place. The patches must be in order and not
// overlap, as the repairs give them.
func Patched(r io.ReaderAt, patches []Patch) io.ReaderAt {
	if len(patches) == 0 {
		return r
	}
	return &patched{r: r, patches: patches}
}

type patched struct {
	r       io.ReaderAt
	patches []Patch
}

func (p *patched) ReadAt(b []byte, off int64) (int, error) {
	n, err := p.r.ReadAt(b, off)
	end := off + int64(n)
	// The first patch that ends after off.
	i, _ := slices.BinarySearchFunc(p.patches, off, func(patch Patch, off int64) int {
		if patch.Offset+int64(len(patch.Data)) <= off {
			return -1
		}
		return 1
	})
	for _, patch := range p.patches[i:] {
		if patch.Offset >= end {
			break
		}
		if patch.Offset < off {
			copy(b[:n], patch.Data[off-patch.Offset:])
		} else {
			copy(b[patch.Offset-off:n], patch.Data)
		}
	}
	return n, err //nolint:wrapcheck // the error of the reader, as it is
}

// readAt fills p from off. Data that ends before that is an error.
func readAt(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("reading %d bytes at %d: %w", len(p), off, err)
}

// each reads from start to end in pieces, and gives them to visit.
func each(r io.ReaderAt, start, end int64, buf []byte, visit func([]byte)) error {
	for start < end {
		piece := buf[:min(int64(len(buf)), end-start)]
		if err := readAt(r, piece, start); err != nil {
			return err
		}
		visit(piece)
		start += int64(len(piece))
	}
	return nil
}

// copyRange writes the bytes of r from start to end to w.
func copyRange(w io.Writer, r io.ReaderAt, start, end int64, buf []byte) error {
	var failed error
	err := each(r, start, end, buf, func(piece []byte) {
		if failed == nil {
			_, failed = w.Write(piece)
		}
	})
	if failed != nil {
		return failed //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	return err
}

var ecma = crc64.MakeTable(crc64.ECMA)

// CRC64 gives the CRC-64 of data as the xz format has it. It covers each chunk
// of a RAR 5 recovery record.
func CRC64(data []byte) uint64 { return crc64.Checksum(data, ecma) }

// UpdateState64 adds data to the CRC-64 that starts from zero and has no last
// step. RAR 5 keeps it for each data shard.
func UpdateState64(state uint64, data []byte) uint64 {
	return ^crc64.Update(^state, ecma, data)
}

// fromCode turns the errors of the codes into the errors of this package.
func fromCode(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, reedsolomon.ErrSingular):
		return ErrDuplicate
	case errors.Is(err, reedsolomon.ErrErasures):
		return ErrDamage
	}
	return ErrShards
}
