// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the solver of src/recovery/rar5/implementation.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: it works on a stripe of the shards at a time.

package recovery

import (
	"crypto/subtle"
	"io"

	"github.com/xo/magic/compress/rar/internal/reedsolomon"
)

const (
	// stripeMemory bounds the sums of one stripe, and minStripe is the least
	// that a stripe takes, whatever the bound.
	stripeMemory = 16 << 20
	minStripe    = 4 << 10
)

// Volume is one volume of a set, or one shard of an archive. R is nil if it is
// missing.
type Volume struct {
	R    io.ReaderAt
	Size int64
}

// section gives part of a file as a volume.
func section(r io.ReaderAt, offset, size int64) Volume {
	return Volume{R: io.NewSectionReader(r, offset, size), Size: size}
}

// stripeWidth gives the bytes of each shard to work on at once, for a number of
// sums. It is even.
func stripeWidth(size, rows int64) int {
	width := min(bufferSize, max(stripeMemory/(rows+reedsolomon.Batch), minStripe))
	return int(max(min(width, size), 2) &^ 1)
}

// addVolumes adds a stripe of each volume to a sum, some volumes at a time. The
// buffer holds that many stripes. A missing volume adds nothing. The function
// visit can be nil, and gets each piece that was read.
func addVolumes(
	add func(int, ...[]byte), batch int, volumes []Volume, column int64, span int, buf []byte, visit func(int, []byte),
) error {
	inputs := make([][]byte, 0, 2*reedsolomon.Batch)
	for i, v := range volumes {
		b := buf[len(inputs)*span:][:0]
		if v.R != nil && column < v.Size {
			b = b[:min(int64(span), v.Size-column)]
			if err := readAt(v.R, b, column); err != nil {
				return err
			}
			if visit != nil {
				visit(i, b)
			}
		}
		if inputs = append(inputs, b); len(inputs) == batch || i == len(volumes)-1 {
			add(i+1-len(inputs), inputs...)
			inputs = inputs[:0]
		}
	}
	return nil
}

// solve makes the missing volumes of a RAR 5 code, in stripes. There is one row
// of parity for each, and rows gives the indexes of these. The volumes that are
// missing have no reader. Each row less all volumes that are there leaves a sum
// of the missing ones, and the inverse of their matrix takes these sums apart.
// The function emit gets each stripe with the place of its volume in missing.
func solve(
	volumes []Volume, missing, rows []int, parity []Volume, size int64, emit func(int, int64, []byte) error,
) error {
	inverse, err := reedsolomon.InverseCauchy16(len(volumes), rows, missing)
	if err != nil {
		return fromCode(err)
	}
	matrix, err := reedsolomon.Cauchy16(len(volumes), rows, 0)
	if err != nil {
		return fromCode(err)
	}
	width := stripeWidth(size, 2*int64(len(rows)))
	there := reedsolomon.NewSum16(matrix, width)
	lost := reedsolomon.NewSum16(inverse, width)
	buf := make([]byte, reedsolomon.Batch*width)
	row := make([]byte, width)
	for column := int64(0); column < size; column += int64(width) {
		span := int(min(int64(width), size-column))
		there.Reset(span)
		lost.Reset(span)
		if err := addVolumes(there.Add, reedsolomon.Batch, volumes, column, span, buf, nil); err != nil {
			return err
		}
		add := func(i int, inputs ...[]byte) {
			for j, input := range inputs {
				there.Row(i+j, row[:span])
				subtle.XORBytes(input, input, row[:span])
			}
			lost.Add(i, inputs...)
		}
		if err := addVolumes(add, reedsolomon.Batch, parity, column, span, buf, nil); err != nil {
			return err
		}
		for i := range missing {
			lost.Row(i, row[:span])
			if err := emit(i, column, row[:span]); err != nil {
				return err
			}
		}
	}
	return nil
}
