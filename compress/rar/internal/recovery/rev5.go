// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the recovery volumes of src/rar50.rs of the crate rars, at
// the commit that docs/upstream/upstreams.tsv names (D74), and changes it: it
// adds an encoder, which rars does not have.

package recovery

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"slices"

	"github.com/xo/magic/compress/rar/internal/reedsolomon"
)

// A recovery volume of RAR 5 is a signature, the CRC32 of its header, the size
// of its header, the header, and one row of parity over all the volumes. The
// header holds the size and the CRC32 of each volume.

const (
	rev5Signature = "Rar!\x1aRev"
	rev5Prefix    = 16
	rev5Fixed     = 11
	rev5Entry     = 12
	rev5MaxHeader = 0x100000
)

// VolumeSum is what a RAR 5 recovery volume knows of one volume.
type VolumeSum struct {
	Size  int64
	CRC32 uint32
}

// VolumeState tells what a repair did with one volume.
type VolumeState int

const (
	// Rebuilt is a volume that was missing or damaged.
	Rebuilt VolumeState = iota
	// Intact is a volume that passed a check.
	Intact
	// Unchecked is a volume that nothing could check. RAR 5 has none.
	Unchecked
)

// String gives the name that rars uses.
func (s VolumeState) String() string {
	switch s {
	case Rebuilt:
		return "rebuilt"
	case Intact:
		return "intact"
	case Unchecked:
		return "unchecked"
	}
	return fmt.Sprintf("VolumeState(%d)", int(s))
}

// Rev5 is a recovery volume of RAR 5.
type Rev5 struct {
	// Index is its place among the recovery volumes, from 0, and Count is how
	// many there are.
	Index, Count int
	// Volumes are the volumes of the set.
	Volumes []VolumeSum
	// Parity is the row of parity.
	Parity Volume
}

// IsRev5 tells whether a file that starts with b is a recovery volume of RAR 5.
func IsRev5(b []byte) bool { return bytes.HasPrefix(b, []byte(rev5Signature)) }

// ParseRev5 reads the header of a recovery volume of size bytes, and checks the
// CRC32 of all of it. The result reads its parity from r later.
func ParseRev5(r io.ReaderAt, size int64) (*Rev5, error) {
	prefix := make([]byte, rev5Prefix)
	if size < rev5Prefix {
		return nil, fmt.Errorf("%w: it is too short", ErrVolume)
	}
	if err := readAt(r, prefix, 0); err != nil {
		return nil, err
	}
	if !IsRev5(prefix) {
		return nil, fmt.Errorf("%w: it has no RAR 5 signature", ErrVolume)
	}
	le := binary.LittleEndian
	headerSize := int64(le.Uint32(prefix[12:]))
	if headerSize < rev5Fixed || headerSize > rev5MaxHeader || headerSize > size-rev5Prefix {
		return nil, fmt.Errorf("%w: its header size is %d", ErrVolume, headerSize)
	}
	header := make([]byte, headerSize)
	if err := readAt(r, header, rev5Prefix); err != nil {
		return nil, err
	}
	crc := crc32.Update(crc32.ChecksumIEEE(prefix[12:]), crc32.IEEETable, header)
	if crc != le.Uint32(prefix[8:]) {
		return nil, fmt.Errorf("%w: header of a recovery volume", ErrChecksum)
	}
	if header[0] != 1 {
		return nil, fmt.Errorf("%w: its version is %d", ErrVolume, header[0])
	}
	data, count := int(le.Uint16(header[1:])), int(le.Uint16(header[3:]))
	number := int(le.Uint16(header[5:]))
	if number < data || number >= data+count {
		return nil, fmt.Errorf("%w: its number is %d of %d and %d", ErrVolume, number, data, count)
	}
	if len(header) < rev5Fixed+data*rev5Entry {
		return nil, fmt.Errorf("%w: its table is cut", ErrVolume)
	}
	v := &Rev5{Index: number - data, Count: count, Volumes: make([]VolumeSum, data)}
	for i := range v.Volumes {
		entry := header[rev5Fixed+i*rev5Entry:]
		volumeSize := le.Uint64(entry)
		if volumeSize > math.MaxInt64 {
			return nil, fmt.Errorf("%w: volume %d has %d bytes", ErrVolume, i+1, volumeSize)
		}
		v.Volumes[i] = VolumeSum{Size: int64(volumeSize), CRC32: le.Uint32(entry[8:])}
	}
	start := rev5Prefix + headerSize
	v.Parity = Volume{R: io.NewSectionReader(r, start, size-start), Size: size - start}
	sum, err := checksum32(v.Parity)
	if err != nil {
		return nil, err
	}
	if sum != le.Uint32(header[7:]) {
		return nil, fmt.Errorf("%w: parity of a recovery volume", ErrChecksum)
	}
	return v, nil
}

func checksum32(v Volume) (uint32, error) {
	var crc uint32
	err := each(v.R, 0, v.Size, make([]byte, bufferSize), func(b []byte) {
		crc = crc32.Update(crc, crc32.IEEETable, b)
	})
	return crc, err
}

// Place gives the volume of the set that a file is by its size and its CRC32,
// or -1. It tries named first, which can be -1.
func (v *Rev5) Place(named int, sum VolumeSum) int {
	if named >= 0 && named < len(v.Volumes) && v.Volumes[named] == sum {
		return named
	}
	return slices.Index(v.Volumes, sum)
}

// Create makes the storage of a rebuilt volume that has size bytes.
type Create func(index int, size int64) (Storage, error)

// RepairRev5 rebuilds the volumes that are missing, or that do not have the
// size and the CRC32 that the recovery volumes give. The volumes are in the
// order of the set. It gives the state of each volume, and writes the rebuilt
// ones to what create gives. After an error, they are not good.
func RepairRev5(volumes []Volume, revs []*Rev5, create Create) ([]VolumeState, error) {
	if len(revs) == 0 {
		return nil, fmt.Errorf("%w: there is none", ErrVolume)
	}
	first := revs[0]
	if len(volumes) != len(first.Volumes) {
		return nil, fmt.Errorf("%w: it is for %d volumes, not %d", ErrVolume, len(first.Volumes), len(volumes))
	}
	seen := make(map[int]bool, len(revs))
	for _, rev := range revs {
		if rev.Count != first.Count || rev.Parity.Size != first.Parity.Size || !slices.Equal(rev.Volumes, first.Volumes) {
			return nil, fmt.Errorf("%w: it is of another set", ErrVolume)
		}
		if seen[rev.Index] {
			return nil, ErrDuplicate
		}
		seen[rev.Index] = true
	}

	states := make([]VolumeState, len(volumes))
	var missing []int
	size := first.Parity.Size
	input := int64(len(revs)) * size
	for i, v := range volumes {
		if v.R != nil && v.Size == first.Volumes[i].Size {
			sum, err := checksum32(v)
			if err != nil {
				return nil, err
			}
			if sum == first.Volumes[i].CRC32 {
				if v.Size > size {
					return nil, ErrShardSize
				}
				states[i] = Intact
				input += v.Size
				continue
			}
		}
		missing = append(missing, i)
	}
	if len(volumes) == 0 {
		return nil, ErrShards
	}
	if size&1 != 0 {
		return nil, ErrShardSize
	}
	if len(missing) > len(revs) {
		return nil, fmt.Errorf("%w: %d volumes to rebuild and %d recovery volumes", ErrDamage, len(missing), len(revs))
	}
	if size > math.MaxInt64/math.MaxUint16/8 {
		return nil, ErrWorkspace
	}
	err := admitSolve(int64(len(volumes)), int64(len(missing)), size, int64(len(volumes))*size, 0, workspaceLimit(input))
	if err != nil {
		return nil, err
	}
	if len(missing) == 0 {
		return states, nil
	}

	volumes = slices.Clone(volumes)
	rows, parity := make([]int, len(missing)), make([]Volume, len(missing))
	out := make([]Storage, len(missing))
	for i, index := range missing {
		volumes[index] = Volume{}
		rows[i], parity[i] = revs[i].Index, revs[i].Parity
		if first.Volumes[index].Size > size {
			return nil, ErrShardSize
		}
		if out[i], err = create(index, first.Volumes[index].Size); err != nil {
			return nil, err
		}
	}
	sums := make([]uint32, len(missing))
	err = solve(volumes, missing, rows, parity, size, func(i int, column int64, b []byte) error {
		b = b[:max(min(int64(len(b)), first.Volumes[missing[i]].Size-column), 0)]
		if len(b) == 0 {
			return nil
		}
		sums[i] = crc32.Update(sums[i], crc32.IEEETable, b)
		_, err := out[i].WriteAt(b, column)
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	})
	if err != nil {
		return nil, err
	}
	for i, index := range missing {
		if sums[i] != first.Volumes[index].CRC32 {
			return nil, fmt.Errorf("%w: rebuilt volume %d", ErrChecksum, index+1)
		}
	}
	return states, nil
}

// EncodeRev5 writes a recovery volume to each of out for a set of volumes. The
// files are as long as the longest volume and a header.
func EncodeRev5(volumes []Volume, out []io.WriterAt) error {
	data, count := len(volumes), len(out)
	if data == 0 || count == 0 || data+count > reedsolomon.Order16 {
		return ErrShards
	}
	le := binary.LittleEndian
	header := make([]byte, rev5Prefix+rev5Fixed+data*rev5Entry)
	if len(header)-rev5Prefix > rev5MaxHeader {
		return ErrShards
	}
	var size int64
	for i, v := range volumes {
		sum, err := checksum32(v)
		if err != nil {
			return err
		}
		size = max(size, v.Size)
		entry := header[rev5Prefix+rev5Fixed+i*rev5Entry:]
		le.PutUint64(entry, uint64(v.Size))
		le.PutUint32(entry[8:], sum)
	}
	size += size & 1

	matrix, err := reedsolomon.Cauchy16(data, nil, count)
	if err != nil {
		return fromCode(err)
	}
	width := stripeWidth(size, int64(count))
	sum := reedsolomon.NewSum16(matrix, width)
	sums := make([]uint32, count)
	buf := make([]byte, reedsolomon.Batch*width)
	for column := int64(0); column < size; column += int64(width) {
		span := int(min(int64(width), size-column))
		sum.Reset(span)
		if err := addVolumes(sum.Add, reedsolomon.Batch, volumes, column, span, buf, nil); err != nil {
			return err
		}
		for i, w := range out {
			b := buf[:span]
			sum.Row(i, b)
			sums[i] = crc32.Update(sums[i], crc32.IEEETable, b)
			if _, err := w.WriteAt(b, int64(len(header))+column); err != nil {
				return err //nolint:wrapcheck // the error of the reader or the output, as it is
			}
		}
	}

	copy(header, rev5Signature)
	le.PutUint32(header[12:], uint32(len(header)-rev5Prefix))
	header[16] = 1
	le.PutUint16(header[17:], uint16(data))
	le.PutUint16(header[19:], uint16(count))
	for i, w := range out {
		le.PutUint16(header[21:], uint16(data+i))
		le.PutUint32(header[23:], sums[i])
		le.PutUint32(header[8:], crc32.ChecksumIEEE(header[12:]))
		if _, err := w.WriteAt(header, 0); err != nil {
			return err //nolint:wrapcheck // the error of the output, as it is
		}
	}
	return nil
}
