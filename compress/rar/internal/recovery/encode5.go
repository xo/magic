// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the encoder of src/recovery/rar5/implementation.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package recovery

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"io"
	"math"

	"github.com/xo/magic/compress/rar/internal/reedsolomon"
)

const (
	// MaxPercent is the largest recovery record that PlanRecord makes. The rar
	// of RARLAB takes at most this for RAR 5.
	MaxPercent = 1000

	maxDataShards = 200
	kib           = 1024

	// chunkHeader is the header of a chunk without a CRC for each data shard.
	chunkHeader = 0x48
)

// Plan is the shape of a RAR 5 recovery record. The record protects everything
// before it. It cuts that into data shards, and holds a chunk for each recovery
// shard. A chunk is a header and as many bytes of parity as a data shard has.
type Plan struct {
	DataShards     int64
	RecoveryShards int64
	// GroupSize is the bytes of one data shard. It is even.
	GroupSize int64
	// HeaderSize is the header of a chunk, and ShardSize is the whole chunk.
	HeaderSize int64
	ShardSize  int64
}

// PlanRecord gives the shape of the record that protects size bytes with some
// percentage of recovery data. It fails with ErrPercent over MaxPercent.
//
// rars stops at 100. RARLAB rar 7.23 follows the same formula without that
// limit up to 1000. Above 1000 it writes a record of 200 percent, although it
// says that it uses 1000. A caller that wants that must ask for 200.
func PlanRecord(size int64, percent int) (Plan, error) {
	if percent < 0 || percent > MaxPercent {
		return Plan{}, fmt.Errorf("%w: expected 0 to %d, got: %d", ErrPercent, MaxPercent, percent)
	}
	if size < 0 {
		return Plan{}, ErrPlan
	}
	p := Plan{DataShards: maxDataShards}
	if size < maxDataShards*kib {
		p.DataShards = max((size+kib-1)/kib, 1)
	}
	p.RecoveryShards = int64(percent) * p.DataShards / 100
	if p.RecoveryShards == 0 && size < maxDataShards*kib {
		p.RecoveryShards = 1
	}
	p.GroupSize = size / p.DataShards
	if size%p.DataShards != 0 {
		p.GroupSize++
	}
	p.GroupSize += p.GroupSize & 1
	p.HeaderSize = chunkHeader + 8*p.DataShards
	p.ShardSize = p.HeaderSize + p.GroupSize
	return p, nil
}

// PayloadSize gives the size of the whole record. It fails with ErrPlan if the
// fields of the format cannot hold the shape. With 200 data shards, a record
// protects at most 858,993,124,400 bytes.
func (p Plan) PayloadSize() (int64, error) {
	if p.DataShards < 0 || p.DataShards > math.MaxUint16 ||
		p.RecoveryShards < 0 || p.RecoveryShards > math.MaxUint16 ||
		p.GroupSize < 0 || p.ShardSize > math.MaxUint32 ||
		p.HeaderSize != chunkHeader+8*p.DataShards ||
		p.ShardSize-p.HeaderSize != p.GroupSize {
		return 0, ErrPlan
	}
	return p.RecoveryShards * p.ShardSize, nil
}

// EncodeOptions says what an encoder can use.
type EncodeOptions struct {
	// Memory is the most parity to hold in memory, in bytes. Zero stands for
	// DefaultMemory. The work itself takes up to about 16 MiB more.
	Memory int64
	// Scratch holds the parity when it exceeds Memory. It can be nil, and then
	// the encoder fails with ErrScratch instead. An encoder of RAR 2.0 to 4.x
	// records never needs it.
	Scratch Storage
}

func (o EncodeOptions) memory() int64 {
	if o.Memory == 0 {
		return DefaultMemory
	}
	return o.Memory
}

// Written tells what an encoder wrote.
type Written struct {
	Size  int64
	CRC32 uint32
}

// EncodeRecord writes the recovery record that protects the first size bytes
// of body, which are everything in the archive before the record. The bytes do
// not depend on the options.
func EncodeRecord(w io.Writer, body io.ReaderAt, size int64, p Plan, o EncodeOptions) (Written, error) {
	return encodeRecord(w, body, size, size, p, nil, o)
}

// encodeRecord writes a record whose shards take in the covered bytes of body.
// These are the protected ones, and in some records of RAR one more. The mark is
// the last field of each header, or nil for the one of rars.
func encodeRecord(
	w io.Writer, body io.ReaderAt, size, covered int64, p Plan, mark *uint64, o EncodeOptions,
) (Written, error) {
	total, err := p.PayloadSize()
	if err != nil {
		return Written{}, err
	}
	if size < 0 || max(size, covered) > p.GroupSize*p.DataShards {
		return Written{}, ErrPrefix
	}
	if p.DataShards == 0 || p.RecoveryShards == 0 {
		return Written{}, ErrShards
	}
	if p.GroupSize&1 != 0 {
		return Written{}, ErrShardSize
	}

	parity := o.Scratch
	parityBytes := p.RecoveryShards * p.GroupSize
	if parityBytes <= min(o.memory(), math.MaxInt) {
		parity = &Memory{data: make([]byte, parityBytes)}
	} else if parity == nil {
		return Written{}, ErrScratch
	}
	states, err := encodeParity(parity, body, covered, p)
	if err != nil {
		return Written{}, err
	}

	// Every chunk repeats the CRC of the first row of parity, so it comes
	// before the first chunk.
	buf := make([]byte, min(p.GroupSize, bufferSize))
	var rowState uint64
	err = each(parity, 0, p.GroupSize, buf, func(b []byte) { rowState = UpdateState64(rowState, b) })
	if err != nil {
		return Written{}, err
	}
	if mark != nil {
		rowState = *mark
	}
	header := make([]byte, p.HeaderSize)
	copy(header, "{RB}")
	le := binary.LittleEndian
	le.PutUint32(header[0x0c:], uint32(p.ShardSize))
	le.PutUint32(header[0x10:], uint32(p.HeaderSize))
	header[0x14] = 1
	header[0x15] = 1
	// The bytes of the last data shard, which can be short.
	last := min(max(covered-p.GroupSize*(p.DataShards-1), 0), p.GroupSize)
	le.PutUint32(header[0x1e:], uint32(last))
	le.PutUint64(header[0x22:], uint64(size))
	le.PutUint64(header[0x2a:], uint64(p.GroupSize))
	le.PutUint64(header[0x32:], uint64(p.ShardSize))
	le.PutUint16(header[0x3a:], uint16(p.DataShards))
	le.PutUint16(header[0x3c:], uint16(p.RecoveryShards))
	for i, state := range states {
		le.PutUint64(header[0x40+8*i:], state)
	}
	le.PutUint64(header[p.HeaderSize-8:], rowState)

	out := Written{Size: total}
	for i := range p.RecoveryShards {
		le.PutUint16(header[0x3e:], uint16(i))
		start := i * p.GroupSize
		crc := crc64.Update(0, ecma, header[0x0c:])
		err := each(parity, start, start+p.GroupSize, buf, func(b []byte) { crc = crc64.Update(crc, ecma, b) })
		if err != nil {
			return Written{}, err
		}
		le.PutUint64(header[0x04:], crc)
		if _, err := w.Write(header); err != nil {
			return Written{}, err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
		out.CRC32 = crc32.Update(out.CRC32, crc32.IEEETable, header)
		sum := crcWriter{w: w, crc: &out.CRC32}
		if err := copyRange(sum, parity, start, start+p.GroupSize, buf); err != nil {
			return Written{}, err
		}
	}
	return out, nil
}

// crcWriter adds what it writes to a CRC32.
type crcWriter struct {
	w   io.Writer
	crc *uint32
}

func (c crcWriter) Write(p []byte) (int, error) {
	*c.crc = crc32.Update(*c.crc, crc32.IEEETable, p)
	return c.w.Write(p) //nolint:wrapcheck // the error of the reader or the output, as it is
}

// encodeParity writes the parity rows one after the other, and gives the CRC
// of each data shard. It works on a stripe of the shards at a time.
func encodeParity(parity io.WriterAt, body io.ReaderAt, size int64, p Plan) ([]uint64, error) {
	matrix, err := reedsolomon.Cauchy16(int(p.DataShards), nil, int(p.RecoveryShards))
	if err != nil {
		return nil, fromCode(err)
	}
	states := make([]uint64, p.DataShards)
	width := stripeWidth(p.GroupSize, p.RecoveryShards)
	sum := reedsolomon.NewSum16(matrix, width)
	row := make([]byte, width)
	buf := make([]byte, reedsolomon.Batch*width)
	volumes := make([]Volume, p.DataShards)
	for i := range volumes {
		start := min(int64(i)*p.GroupSize, size)
		volumes[i] = section(body, start, min(p.GroupSize, size-start))
	}
	for column := int64(0); column < p.GroupSize; column += int64(width) {
		span := int(min(int64(width), p.GroupSize-column))
		sum.Reset(span)
		err := addVolumes(sum.Add, reedsolomon.Batch, volumes, column, span, buf, func(i int, b []byte) {
			states[i] = UpdateState64(states[i], b)
		})
		if err != nil {
			return nil, err
		}
		for i := range matrix.Rows() {
			sum.Row(i, row[:span])
			if _, err := parity.WriteAt(row[:span], int64(i)*p.GroupSize+column); err != nil {
				return nil, err //nolint:wrapcheck // the error of the reader or the output, as it is
			}
		}
	}
	return states, nil
}
