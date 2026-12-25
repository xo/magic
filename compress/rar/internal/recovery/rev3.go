// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/recovery/rar3/implementation.rs and the recovery
// volumes of src/rar15_40.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: it adds an encoder,
// which rars does not have.

package recovery

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/xo/magic/compress/rar/internal/reedsolomon"
)

const (
	// rev3Trailer is the end of a recovery volume from RAR 3.0 on: the volumes
	// less one, the recovery volumes less one, the index of this one, and the
	// CRC32 of everything before it. It takes the place of parity that is
	// zero, because the volumes of RAR end in seven zeros.
	rev3Trailer = 7

	// maxChecks is the spare rows to look at. Two find a damaged volume. A third
	// makes it unlikely that two damaged ones look like one.
	maxChecks = 3
)

// Rev3 is a recovery volume of RAR 3.x or 4.x.
type Rev3 struct {
	// Index is its place among the recovery volumes, from 0, and Count is how
	// many there are.
	Index, Count int
	// Data is the number of volumes in the set.
	Data int
	// Trailer tells that the volume has a trailer. The parity of the end of the
	// volumes is then lost, which is only good if they end in zeros.
	Trailer bool
	// Parity is the row of parity, with zeros in place of a trailer. It is as
	// long as the longest volume.
	Parity Volume
}

// ParseRev3 reads the place of a recovery volume of size bytes from its
// trailer. A volume without a good trailer can be of an older version, which
// has its place in its name alone, such as set_4_2_1.rev: four volumes, two
// recovery volumes, and the first of them. The name can be a path or empty.
func ParseRev3(name string, r io.ReaderAt, size int64) (*Rev3, error) {
	if size >= rev3Trailer {
		trailer := make([]byte, rev3Trailer)
		if err := readAt(r, trailer, size-rev3Trailer); err != nil {
			return nil, err
		}
		sum, err := checksum32(Volume{R: r, Size: size - 4})
		if err != nil {
			return nil, err
		}
		if sum == binary.LittleEndian.Uint32(trailer[3:]) {
			zeros := []Patch{{Offset: size - rev3Trailer, Data: make([]byte, rev3Trailer)}}
			return &Rev3{
				Index: int(trailer[2]), Count: int(trailer[1]) + 1, Data: int(trailer[0]) + 1, Trailer: true,
				Parity: Volume{R: Patched(r, zeros), Size: size},
			}, nil
		}
	}
	data, count, number, ok := oldRevNumbers(name)
	if !ok {
		return nil, fmt.Errorf("%w: it has no RAR 5 signature, valid RAR 3 trailer or old-style name", ErrVolume)
	}
	return &Rev3{Index: number - 1, Count: count, Data: data, Parity: Volume{R: r, Size: size}}, nil
}

// oldRevNumbers gives the three numbers at the end of an old name, each from 1
// to 255. A new name ends in one number, so the date in
// set_24_12_22.part1.rev is not taken for them.
func oldRevNumbers(name string) (data, count, number int, ok bool) {
	stem := filepath.Base(name)
	if i := strings.LastIndexByte(stem, '.'); i > 0 {
		stem = stem[:i]
	}
	fields := strings.Split(stem, "_")
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	fields = fields[len(fields)-3:]
	// The first number can follow a name at once, as in set.part4_2_1.
	digits := strings.TrimRight(fields[0], "0123456789")
	fields[0] = fields[0][len(digits):]
	var numbers [3]int
	for i, field := range fields {
		n, err := strconv.ParseUint(field, 10, 8)
		if err != nil || n == 0 || field[0] == '+' {
			return 0, 0, 0, false
		}
		numbers[i] = int(n)
	}
	return numbers[0], numbers[1], numbers[2], true
}

// CheckVolume looks at one volume of RAR 3.x or 4.x on its own, by its headers
// and the CRC of its end block. Damaged tells that it cannot be read, or that
// the CRC does not match. If damaged is false, the state is Intact or
// Unchecked. The end is where the volume ends: zeros can follow in one that was
// rebuilt to the length of a recovery volume.
type CheckVolume func(v Volume) (state VolumeState, damaged bool, end int64, err error)

// Repaired3 is what RepairRev3 did with one volume.
type Repaired3 struct {
	State VolumeState
	// Size is the size of the volume. The storage of a rebuilt volume can hold
	// zeros after it, which the caller cuts off.
	Size int64
}

// RepairRev3 rebuilds the volumes that are missing or damaged. The volumes are
// in the order of the set, and count is the number of recovery volumes that the
// set had.
//
// A recovery volume that no missing volume needs checks the rest. One alone
// shows that something is wrong, and two also find the damaged volume. If it is
// not clear which volume is wrong, the repair fails with ErrDisagree.
//
// The result verified tells whether checksums or a recovery volume that was not
// needed confirm all volumes.
func RepairRev3(
	volumes []Volume, count int, revs []*Rev3, check CheckVolume, create Create,
) (out []Repaired3, verified bool, err error) {
	volumes = append([]Volume(nil), volumes...)
	revs = append([]*Rev3(nil), revs...)
	out = make([]Repaired3, len(volumes))
	allIntact, sound := true, true
	for i, v := range volumes {
		if v.R != nil {
			state, damaged, _, err := check(v)
			if err != nil {
				return nil, false, err
			}
			if damaged {
				volumes[i] = Volume{}
			} else {
				out[i] = Repaired3{State: state, Size: v.Size}
			}
		}
		allIntact = allIntact && out[i].State == Intact
		sound = sound && (volumes[i].R == nil || out[i].State == Intact)
	}

	result, position, err := checkSpares(volumes, count, revs)
	if err != nil {
		return nil, false, err
	}
	switch {
	case result == noSpare || result == agrees:
	case allIntact:
		// Every volume is good, so a recovery volume is not. No volume needs it.
	case result == oneDamaged && position >= len(volumes):
		kept := revs[:0]
		for _, rev := range revs {
			if rev.Index != position-len(volumes) {
				kept = append(kept, rev)
			}
		}
		revs = kept
	case result == oneDamaged && out[position].State == Unchecked:
		volumes[position] = Volume{}
		out[position] = Repaired3{}
	default:
		return nil, false, ErrDisagree
	}
	if result != noSpare {
		for i := range out {
			if out[i].State == Unchecked {
				out[i].State = Intact
			}
		}
	}

	rebuilt, err := rebuildRev3(volumes, count, revs, create)
	if err != nil {
		return nil, false, err
	}
	if rebuilt != nil && slices.ContainsFunc(revs, func(rev *Rev3) bool { return rev.Trailer }) {
		// rar writes such files for volumes with encrypted headers.
		room, err := roomRev3(volumes, revs[0].Parity.Size)
		if err != nil {
			return nil, false, err
		}
		if !room {
			return nil, false, fmt.Errorf("%w: it has no parity of the end of the volumes", ErrVolume)
		}
	}
	summed := !slices.ContainsFunc(revs, func(rev *Rev3) bool { return !rev.Trailer })
	for i, storage := range rebuilt {
		if storage == nil {
			continue
		}
		state, damaged, end, err := check(Volume{R: storage, Size: revs[0].Parity.Size})
		if err != nil {
			return nil, false, err
		}
		if damaged {
			return nil, false, ErrDisagree
		}
		out[i].Size = end
		sound = sound && (summed || state == Intact)
	}
	return out, sound || result != noSpare, nil
}

// arrange puts the recovery volumes in their places after the volumes, and
// checks that the sizes fit. It gives the positions that have nothing, too.
func arrange(volumes []Volume, count int, revs []*Rev3) (all []Volume, erasures []int, err error) {
	if len(volumes) == 0 || len(volumes)+count > reedsolomon.Order8 {
		return nil, nil, ErrShards
	}
	if len(revs) == 0 || count <= 0 {
		return nil, nil, ErrShards
	}
	all = make([]Volume, len(volumes)+count)
	copy(all, volumes)
	size := revs[0].Parity.Size
	for _, rev := range revs {
		if rev.Index < 0 || rev.Index >= count || rev.Parity.Size != size {
			return nil, nil, ErrShardSize
		}
		place := &all[len(volumes)+rev.Index]
		if place.R != nil {
			return nil, nil, ErrDuplicate
		}
		*place = rev.Parity
	}
	for i, v := range all {
		if v.R == nil {
			erasures = append(erasures, i)
		} else if v.Size > size {
			return nil, nil, ErrShardSize
		}
	}
	return all, erasures, nil
}

// spareResult is what the recovery volumes that nothing needs say.
type spareResult int

const (
	// noSpare tells that every recovery volume is needed.
	noSpare spareResult = iota
	agrees
	// oneDamaged tells that one volume alone can be wrong.
	oneDamaged
	// disagrees tells that it is not clear what is wrong.
	disagrees
)

// checkSpares checks the volumes with the recovery volumes that are left when
// every missing volume has one. The position counts the volumes, and then the
// recovery volumes.
//
// Without the missing volumes, a codeword has one redundant symbol for each
// spare recovery volume, and all are zero if the rest agree. A wrong volume adds
// the same error to each, times one more power of its field element every time.
// So the ratio between them names it.
func checkSpares(volumes []Volume, count int, revs []*Rev3) (spareResult, int, error) {
	all, erasures, err := arrange(volumes, count, revs)
	if err != nil {
		return 0, 0, err
	}
	if len(erasures) > count {
		return 0, 0, fmt.Errorf("%w: %d volumes are missing with %d recovery volumes", ErrDamage, len(erasures), count)
	}
	checks := min(count-len(erasures), maxChecks)
	if checks == 0 {
		return noSpare, 0, nil
	}

	element := func(position int) byte { return reedsolomon.Exp8(len(all) - position - 1) }
	matrix := reedsolomon.NewMatrix8(checks, len(all))
	for i, v := range all {
		if v.R == nil {
			continue
		}
		factor := element(i)
		for _, erasure := range erasures {
			factor = reedsolomon.Mul8(factor, element(i)^element(erasure))
		}
		for row := range checks {
			matrix.Set(row, i, factor)
			factor = reedsolomon.Mul8(factor, element(i))
		}
	}

	size, err := checkedSize(revs)
	if err != nil {
		return 0, 0, err
	}
	damaged := -1
	err = sumRows(matrix, all, size, func(_ int64, rows [][]byte) error {
		for column := range rows[0] {
			var sums [maxChecks]byte
			var union byte
			for i, row := range rows {
				sums[i] = row[column]
				union |= row[column]
			}
			if union == 0 {
				continue
			}
			explains := func(position int) bool {
				if sums[0] == 0 {
					return false
				}
				for i := 1; i < checks; i++ {
					if sums[i] != reedsolomon.Mul8(element(position), sums[i-1]) {
						return false
					}
				}
				return true
			}
			for i := 0; damaged < 0 && i < len(all); i++ {
				if all[i].R != nil && explains(i) {
					damaged = i
				}
			}
			if checks == 1 || damaged < 0 || !explains(damaged) {
				return errDisagrees
			}
		}
		return nil
	})
	switch {
	case errors.Is(err, errDisagrees):
		return disagrees, 0, nil
	case err != nil:
		return 0, 0, err
	case damaged >= 0:
		return oneDamaged, damaged, nil
	}
	return agrees, 0, nil
}

// errDisagrees stops the check at the first byte that nothing explains.
var errDisagrees = errors.New("volumes disagree")

// checkedSize gives the bytes of each volume to check. The parity of a trailer
// is lost and reads as zeros. The volumes with encrypted headers do not end in
// zeros, so there is nothing to check in these bytes.
func checkedSize(revs []*Rev3) (int64, error) {
	size := revs[0].Parity.Size
	body := max(size-rev3Trailer, 0)
	end := make([]byte, size-body)
	for _, rev := range revs {
		if err := readAt(rev.Parity.R, end, body); err != nil {
			return 0, err
		}
		for _, b := range end {
			if b != 0 {
				return size, nil
			}
		}
	}
	return body, nil
}

// rebuildRev3 makes the missing volumes, each as long as a recovery volume. The
// result holds nil for a volume that is there.
func rebuildRev3(volumes []Volume, count int, revs []*Rev3, create Create) ([]Storage, error) {
	all, erasures, err := arrange(volumes, count, revs)
	if err != nil {
		return nil, err
	}
	missing := 0
	for missing < len(erasures) && erasures[missing] < len(volumes) {
		missing++
	}
	if missing == 0 {
		return nil, nil
	}
	if len(erasures) > count {
		return nil, fmt.Errorf("%w: %d volumes are missing with %d recovery volumes", ErrDamage, len(erasures), count)
	}

	// The erasures are the same in every codeword, so a repair is one matrix. A
	// codeword with a single one gives a column of it.
	coder, err := reedsolomon.NewCoder8(count)
	if err != nil {
		return nil, fromCode(err)
	}
	matrix := reedsolomon.NewMatrix8(missing, len(all))
	codeword := make([]byte, len(all))
	for i, v := range all {
		if v.R == nil {
			continue
		}
		clear(codeword)
		codeword[i] = 1
		if err := coder.Correct(codeword, erasures); err != nil {
			return nil, fromCode(err)
		}
		for row, erasure := range erasures[:missing] {
			matrix.Set(row, i, codeword[erasure])
		}
	}

	size := revs[0].Parity.Size
	out := make([]Storage, len(volumes))
	for _, i := range erasures[:missing] {
		if out[i], err = create(i, size); err != nil {
			return nil, err
		}
	}
	err = sumRows(matrix, all, size, func(column int64, rows [][]byte) error {
		for i, row := range rows {
			if _, err := out[erasures[i]].WriteAt(row, column); err != nil {
				return err //nolint:wrapcheck // the error of the reader or the output, as it is
			}
		}
		return nil
	})
	return out, err
}

// sumRows gives visit the rows of a matrix over the volumes, a stripe at a time.
func sumRows(m *reedsolomon.Matrix8, volumes []Volume, size int64, visit func(int64, [][]byte) error) error {
	const batch = 2 * reedsolomon.Batch
	width := int(max(min(size, bufferSize), 1))
	sum := reedsolomon.NewSum8(m, width)
	buf := make([]byte, batch*width)
	storage := make([]byte, m.Rows()*width)
	rows := make([][]byte, m.Rows())
	for column := int64(0); column < size; column += int64(width) {
		span := int(min(int64(width), size-column))
		sum.Reset(span)
		if err := addVolumes(sum.Add, batch, volumes, column, span, buf, nil); err != nil {
			return err
		}
		for i := range rows {
			rows[i] = storage[i*width:][:span]
			sum.Row(i, rows[i])
		}
		if err := visit(column, rows); err != nil {
			return err
		}
	}
	return nil
}

// RoomRev3 tells whether the longest volumes of a set end in zeros, so that a
// recovery volume can have a trailer in place of the parity of these.
func RoomRev3(volumes []Volume) (bool, error) {
	size := int64(0)
	for _, v := range volumes {
		size = max(size, v.Size)
	}
	if size < rev3Trailer {
		return false, nil
	}
	return roomRev3(volumes, size)
}

func roomRev3(volumes []Volume, size int64) (bool, error) {
	body := max(size-rev3Trailer, 0)
	end := make([]byte, rev3Trailer)
	for _, v := range volumes {
		if v.R == nil || v.Size <= body {
			continue
		}
		b := end[:v.Size-body]
		if err := readAt(v.R, b, body); err != nil {
			return false, err
		}
		for _, c := range b {
			if c != 0 {
				return false, nil
			}
		}
	}
	return true, nil
}

// EncodeRev3 writes a recovery volume to each of out for a set of RAR 1.5 to 4.x
// volumes. The files are as long as the longest volume. If trailer is true, they
// end in the trailer of RAR 3.0 and later, and RoomRev3 must allow it. If not,
// only the name of such a file tells its place, as ParseRev3 reads it.
func EncodeRev3(volumes []Volume, out []io.WriterAt, trailer bool) error {
	data, count := len(volumes), len(out)
	if data == 0 || count == 0 || data+count > reedsolomon.Order8 {
		return ErrShards
	}
	size := int64(0)
	for _, v := range volumes {
		size = max(size, v.Size)
	}
	if size == 0 || trailer && size < rev3Trailer {
		return ErrShardSize
	}
	coder, err := reedsolomon.NewCoder8(count)
	if err != nil {
		return fromCode(err)
	}
	matrix, err := coder.Matrix(data)
	if err != nil {
		return fromCode(err)
	}
	sums := make([]uint32, count)
	body := size
	if trailer {
		body -= rev3Trailer
	}
	err = sumRows(matrix, volumes, body, func(column int64, rows [][]byte) error {
		for i, row := range rows {
			sums[i] = crc32.Update(sums[i], crc32.IEEETable, row)
			if _, err := out[i].WriteAt(row, column); err != nil {
				return err //nolint:wrapcheck // the error of the reader or the output, as it is
			}
		}
		return nil
	})
	if err != nil || !trailer {
		return err
	}
	for i, w := range out {
		trailer := []byte{byte(data - 1), byte(count - 1), byte(i)}
		trailer = binary.LittleEndian.AppendUint32(trailer, crc32.Update(sums[i], crc32.IEEETable, trailer))
		if _, err := w.WriteAt(trailer, body); err != nil {
			return err //nolint:wrapcheck // the error of the reader or the output, as it is
		}
	}
	return nil
}
