// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates src/volume_repair.rs, check_rev3_volume of
// src/rar15_40.rs, and a part of src/volume_name.rs, of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74), and changes it: it adds
// the functions that make recovery volumes, which rars does not have (D76).

package rar

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"path"
	"strconv"
	"strings"

	"github.com/xo/magic/compress/rar/internal/recovery"
)

// VolumeState tells what RepairVolumes found out about a volume.
type VolumeState uint8

// The states of a volume.
const (
	// VolumeIntact is a volume that passed a check.
	VolumeIntact VolumeState = iota + 1
	// VolumeRebuilt is a volume that was missing or damaged, and was made again.
	VolumeRebuilt
	// VolumeUnchecked is a volume that nothing could check. It can be damaged.
	// Only a set of RAR 1.5 to 4.x can have one.
	VolumeUnchecked
)

// RecoveryVolume is a recovery volume of a set, which is a file with the
// extension .rev.
type RecoveryVolume struct {
	// Name is the name of the file. The volumes of some sets of RAR 1.5 to 4.x
	// need it, because only their names tell their place, as in set_4_2_1.rev.
	Name string
	R    io.ReaderAt
	Size int64
}

// VolumeReport tells what RepairVolumes did.
type VolumeReport struct {
	// Volumes holds the state of each volume of the set.
	Volumes []VolumeState
	// Verified tells that checksums, or a recovery volume that no missing volume
	// needed, confirm all volumes. If it is false, one can still be damaged, and
	// then the volumes that were made are damaged too. A set of RAR 5 always has
	// checksums.
	Verified bool
	// Damaged holds the indexes of the recovery volumes that were too damaged to
	// use.
	Damaged []int
}

// RecoveryVolumeCount gives how many recovery volumes a percentage of the
// volumes of a set is. It rounds up, as rar does. The default of rar is 10
// percent.
func RecoveryVolumeCount(volumes, percent int) int {
	if volumes <= 0 || percent <= 0 {
		return 0
	}
	return int(min((int64(volumes)*int64(percent)+99)/100, math.MaxInt32))
}

const (
	// The most volumes and recovery volumes together.
	maxVolumes15 = 255
	maxVolumes50 = 65535
)

// CreateRecoveryVolumes makes recovery volumes for all volumes of a set, which
// must be in their order. RepairVolumes can make as many volumes again as there
// are recovery volumes. A set and its recovery volumes have at most 65535 files
// in RAR 5, and 255 in RAR 1.5 to 4.x. RAR 1.3 has no recovery volumes.
// rar itself makes fewer recovery volumes than volumes for RAR 1.5 to 4.x.
//
// The function create opens each recovery volume, with the name that rar gives
// it. The names follow the name of the first volume. The recovery volumes of
// set.part1.rar are set.part1.rev, set.part2.rev and so on. If the volumes of a
// set of RAR 1.5 to 4.x have no room for a trailer, its recovery volumes have
// names such as set.part4_2_1.rev. Keep these, because nothing else tells the
// place of such a file.
func CreateRecoveryVolumes(
	create func(name string) (io.WriteCloser, error), first string, volumes []Volume, count int, opts *RepairOptions,
) (err error) {
	if len(volumes) == 0 {
		return fault(ErrVolume, "there are no volumes")
	}
	set := make([]recovery.Volume, len(volumes))
	size := int64(0)
	for i, v := range volumes {
		if v.R == nil {
			return fault(ErrVolume, fmt.Sprintf("volume %d is missing", i+1))
		}
		set[i] = recovery.Volume{R: v.R, Size: v.Size}
		size = max(size, v.Size)
	}
	format, _, err := findArchive(volumes[0].R, volumes[0].Size)
	if err != nil {
		return err
	}
	most := maxVolumes50
	switch family(format) {
	case RAR13:
		return fault(ErrUnsupported, "RAR 1.3 has no recovery volumes")
	case RAR15:
		most = maxVolumes15
	}
	if count <= 0 || count > most-len(volumes) {
		return fault(ErrOption, fmt.Sprintf("%d recovery volumes for %d volumes", count, len(volumes)))
	}

	s := &scratch{store: opts.storage()}
	defer func() {
		if e := s.Close(); err == nil {
			err = e
		}
	}()
	size += 1<<10 + int64(len(volumes))*12 // The header of RAR 5.
	out := make([]io.WriterAt, count)
	files := make([]*sized, count)
	for i := range out {
		store, err := s.alloc(size)
		if err != nil {
			return err
		}
		files[i] = &sized{Storage: store}
		out[i] = files[i]
	}
	trailer := true
	if most == maxVolumes50 {
		err = recovery.EncodeRev5(set, out)
	} else {
		if trailer, err = recovery.RoomRev3(set); err == nil {
			err = recovery.EncodeRev3(set, out, trailer)
		}
	}
	if err != nil {
		return repairError(err)
	}
	for i, f := range files {
		name := recoveryName(first, i)
		if !trailer {
			name = oldRecoveryName(first, len(volumes), count, i)
		}
		w, err := create(name)
		if err != nil {
			return err
		}
		if err := copyVolume(w, f, f.size); err != nil {
			return err
		}
	}
	return nil
}

// sized is a storage that knows how much it holds.
type sized struct {
	recovery.Storage
	size int64
}

func (s *sized) WriteAt(b []byte, off int64) (int, error) {
	s.size = max(s.size, off+int64(len(b)))
	return s.Storage.WriteAt(b, off) //nolint:wrapcheck // the error of the storage, as it is
}

// copyVolume writes a volume, and closes it.
func copyVolume(w io.WriteCloser, r io.ReaderAt, size int64) error {
	_, err := io.CopyN(w, io.NewSectionReader(r, 0, size), size)
	if e := w.Close(); err == nil {
		err = e
	}
	return err //nolint:wrapcheck // the error of the storage or the output, as it is
}

// nameIndex gives the position of a volume from the name of its file, or -1. The
// result part tells that the name has the form name.part1.rar, and not name.rar
// and name.r00.
func nameIndex(name string) (index int64, part bool) {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	ext = strings.ToLower(ext)
	switch ext {
	case ".rar", ".exe", ".sfx":
	default:
		if len(ext) != 4 || ext[1] < 'r' || ext[1] > 'z' {
			return -1, false
		}
		n, err := strconv.ParseUint(ext[2:], 10, 8)
		if err != nil {
			return -1, false
		}
		return 1 + 100*int64(ext[1]-'r') + int64(n), false
	}
	const tag = ".part"
	at := len(stem) - len(tag)
	for at >= 0 && !strings.EqualFold(stem[at:at+len(tag)], tag) {
		at--
	}
	if at < 0 {
		return 0, false
	}
	digits := stem[at+len(tag):]
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return -1, true
	}
	return n - 1, true
}

// volumeStem gives what comes before the number in the name of a volume, and how
// many digits the number has.
func volumeStem(first string) (stem string, width int) {
	stem = strings.TrimSuffix(first, path.Ext(first))
	if _, part := nameIndex(first); part {
		short := strings.TrimRight(stem, "0123456789")
		return short, len(stem) - len(short)
	}
	return stem, 1
}

func recoveryName(first string, index int) string {
	stem, width := volumeStem(first)
	return fmt.Sprintf("%s%0*d.rev", stem, width, index+1)
}

func oldRecoveryName(first string, volumes, count, index int) string {
	stem, width := volumeStem(first)
	if n := len(stem); n > 0 && stem[n-1] >= '0' && stem[n-1] <= '9' {
		// The digits would run into the number of volumes. rar writes such names,
		// and then finds no recovery volume.
		stem += "_"
	}
	return fmt.Sprintf("%s%0*d_%0*d_%0*d.rev", stem, width, volumes, width, count, width, index+1)
}

// RepairVolumes makes the missing and the damaged volumes of a set again, with
// its recovery volumes. The volumes are in their order. A missing one has a nil
// R, and the last ones can be left out. The recovery volumes can be in any order.
//
// The function create opens each volume that is made again. The first volume of
// the set is 0. Every volume is made and checked before the first call of create,
// so after an error of the set there was none. A set of RAR 5 holds a checksum of
// each volume. In a set of RAR 1.5 to 4.x, a damaged volume is found by its
// headers and by the checksum in its end header, and by each recovery volume that
// no missing volume needs. The password of the options helps with encrypted
// headers.
//
// RepairVolumes returns ErrRepair if there are fewer good recovery volumes than
// volumes to make.
func RepairVolumes(
	create func(volume int) (io.WriteCloser, error), volumes []Volume, recoveryVolumes []RecoveryVolume, opts *RepairOptions,
) (report *VolumeReport, err error) {
	report = new(VolumeReport)
	revs3, revs5, err := report.parse(recoveryVolumes)
	if err != nil {
		return nil, err
	}
	total := 0
	if len(revs5) > 0 {
		total = len(revs5[0].Volumes)
	} else {
		total = revs3[0].Data
	}
	if len(volumes) > total {
		return nil, fault(ErrRepair, fmt.Sprintf("the set has %d volumes, not %d", total, len(volumes)))
	}
	set := make([]recovery.Volume, total)
	for i, v := range volumes {
		set[i] = recovery.Volume{R: v.R, Size: v.Size}
	}

	s := &scratch{store: opts.storage()}
	defer func() {
		if e := s.Close(); err == nil {
			err = e
		}
	}()
	made := make([]recovery.Storage, total)
	keep := func(i int, size int64) (recovery.Storage, error) {
		made[i], err = s.alloc(size)
		return made[i], err
	}
	report.Volumes = make([]VolumeState, total)
	sizes := make([]int64, total)
	if len(revs5) > 0 {
		states, err := recovery.RepairRev5(set, revs5, keep)
		if err != nil {
			return nil, repairError(err)
		}
		report.Verified = true
		for i, state := range states {
			report.Volumes[i], sizes[i] = volumeStates[state], revs5[0].Volumes[i].Size
		}
	} else {
		ropts := new(ReaderOptions)
		if opts != nil {
			ropts.Password = opts.Password
		}
		check := func(v recovery.Volume) (recovery.VolumeState, bool, int64, error) { return checkVolume15(v, ropts) }
		out, verified, err := recovery.RepairRev3(set, revs3[0].Count, revs3, check, keep)
		if err != nil {
			return nil, repairError(err)
		}
		report.Verified = verified
		for i, v := range out {
			report.Volumes[i], sizes[i] = volumeStates[v.State], v.Size
		}
	}
	for i, store := range made {
		if store == nil {
			continue
		}
		w, err := create(i)
		if err != nil {
			return nil, err
		}
		if err := copyVolume(w, store, sizes[i]); err != nil {
			return nil, err
		}
	}
	return report, nil
}

var volumeStates = [...]VolumeState{
	recovery.Rebuilt: VolumeRebuilt, recovery.Intact: VolumeIntact, recovery.Unchecked: VolumeUnchecked,
}

// parse reads the headers of the recovery volumes, and leaves out the damaged
// ones. All are of one version.
func (r *VolumeReport) parse(files []RecoveryVolume) (revs3 []*recovery.Rev3, revs5 []*recovery.Rev5, err error) {
	var first error
	for i, f := range files {
		if f.R == nil {
			r.Damaged = append(r.Damaged, i)
			continue
		}
		head := make([]byte, min(f.Size, 8))
		if err := readFull(f.R, head, 0); len(head) > 0 && err != nil {
			return nil, nil, err
		}
		if recovery.IsRev5(head) {
			var rev *recovery.Rev5
			if rev, err = recovery.ParseRev5(f.R, f.Size); err == nil {
				revs5 = append(revs5, rev)
			}
		} else {
			var rev *recovery.Rev3
			if rev, err = recovery.ParseRev3(f.Name, f.R, f.Size); err == nil {
				revs3 = append(revs3, rev)
			}
		}
		if err != nil {
			if err = repairError(err); !errors.Is(err, ErrRepair) {
				return nil, nil, err
			}
			r.Damaged = append(r.Damaged, i)
			if first == nil {
				first = err
			}
		}
	}
	switch {
	case len(revs3) > 0 && len(revs5) > 0:
		return nil, nil, fault(ErrRepair, "the recovery volumes are of RAR 3 and of RAR 5")
	case len(revs3) == 0 && len(revs5) == 0:
		if first == nil {
			first = fault(ErrRepair, "there are no recovery volumes")
		}
		return nil, nil, first
	}
	for _, rev := range revs3 {
		if rev.Data != revs3[0].Data || rev.Count != revs3[0].Count {
			return nil, nil, fault(ErrRepair, "the recovery volumes are of different sets")
		}
	}
	return revs3, revs5, nil
}

// checkVolume15 checks one volume of RAR 1.5 to 4.x on its own, and finds where
// it ends. Zeros can follow, as they do in one that was made again to the length
// of a recovery volume.
func checkVolume15(v recovery.Volume, opts *ReaderOptions) (state recovery.VolumeState, damaged bool, end int64, err error) {
	bad := func(err error) (recovery.VolumeState, bool, int64, error) {
		if !ownError(err) {
			return 0, false, 0, err
		}
		if errors.Is(err, ErrPassword) || errors.Is(err, ErrWrongPassword) {
			// It may be good, but its headers are encrypted.
			return recovery.Unchecked, false, v.Size, nil
		}
		return 0, true, v.Size, nil
	}
	format, start, err := findArchive(v.R, v.Size)
	if err != nil {
		return bad(err)
	}
	if format != RAR15 {
		return 0, true, v.Size, nil
	}
	x := &parser15{source: source{r: v.R, sfx: start, size: v.Size - start}, opts: opts, cache: new(keyCache)}
	vol, err := x.parse()
	if err != nil {
		if errors.Is(err, ErrPassword) || errors.Is(err, ErrWrongPassword) || !ownError(err) {
			return bad(err)
		}
		// A volume without an end header can have zeros after its last block.
		_, stop, e := x.endBlock()
		if e != nil && !ownError(e) {
			return bad(e)
		}
		if zeros, e := onlyZeros(v.R, start+stop, v.Size); stop == 0 || !zeros || e != nil {
			return bad(errors.Join(e, err))
		}
		return recovery.Unchecked, false, start + stop, nil
	}
	if vol.cut {
		return 0, true, v.Size, nil
	}
	if !vol.hasEnd {
		return recovery.Unchecked, false, v.Size, nil
	}
	b, _, err := x.endBlock()
	if err != nil {
		return bad(err)
	}
	past := start + b.start + b.total
	zeros, err := onlyZeros(v.R, past, v.Size)
	if err != nil {
		return 0, false, 0, err
	}
	end = v.Size
	if zeros {
		end = past
	}
	at := 7
	if b.flags&long15 != 0 {
		at += 4
	}
	if b.flags&end15DataCRC == 0 || at+4 > len(b.head) {
		return recovery.Unchecked, false, end, nil
	}
	// A program before the first volume counts.
	sum := crc32.NewIEEE()
	if _, err := io.Copy(sum, io.NewSectionReader(v.R, 0, start+b.start)); err != nil {
		return 0, false, 0, err //nolint:wrapcheck // the error of the reader, as it is
	}
	switch {
	case sum.Sum32() != binary.LittleEndian.Uint32(b.head[at:]):
		return 0, true, end, nil
	case zeros:
		return recovery.Intact, false, end, nil
	}
	return recovery.Unchecked, false, end, nil
}

// endBlock finds the end header of a volume that was parsed. If a block is not
// good, stop is where it starts, after at least one file.
func (p *parser15) endBlock() (b *block15, stop int64, err error) {
	encrypted := p.encrypted
	p.encrypted = false
	b, err = p.block(int64(len(sig15)))
	p.encrypted = encrypted
	if err != nil {
		return nil, 0, err
	}
	for pos := b.start + int64(len(b.head)); ; {
		if b, err = p.block(pos); err != nil {
			return nil, stop, err
		}
		if b.kind == head15End {
			return b, pos, nil
		}
		pos += b.total
		if b.kind == head15File || b.kind == head15NewSub {
			f, err := parseFile15(b)
			if err != nil {
				return nil, 0, err
			}
			pos += int64(f.packed) - b.add
			stop = pos
		}
	}
}

// onlyZeros tells whether the bytes from one offset to another are all zero.
func onlyZeros(r io.ReaderAt, from, to int64) (bool, error) {
	b := make([]byte, 4<<10)
	for ; from < to; from += int64(len(b)) {
		b = b[:min(int64(len(b)), to-from)]
		if err := readFull(r, b, from); err != nil {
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
