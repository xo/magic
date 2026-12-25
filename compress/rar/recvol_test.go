package rar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// asSet gives volumes for a repair. An empty one is missing.
func asSet(volumes [][]byte) []Volume {
	set := make([]Volume, len(volumes))
	for i, b := range volumes {
		if b != nil {
			set[i] = Volume{R: bytes.NewReader(b), Size: int64(len(b))}
		}
	}
	return set
}

// makeRecovery makes recovery volumes in memory.
func makeRecovery(volumes [][]byte, first string, count int, o *RepairOptions) (names []string, data [][]byte, err error) {
	m := new(memory)
	err = CreateRecoveryVolumes(func(name string) (io.WriteCloser, error) {
		names = append(names, name)
		return m.create(len(m.volumes))
	}, first, asSet(volumes), count, o)
	return names, m.bytes(), err
}

func asRecovery(names []string, data [][]byte) []RecoveryVolume {
	list := make([]RecoveryVolume, len(names))
	for i, name := range names {
		list[i] = RecoveryVolume{Name: name, R: bytes.NewReader(data[i]), Size: int64(len(data[i]))}
	}
	return list
}

// repairSet repairs volumes in memory, and gives the set with the ones that were
// made.
func repairSet(volumes [][]byte, total int, revs []RecoveryVolume, o *RepairOptions) ([][]byte, *VolumeReport, error) {
	made := make([]*volume, total)
	report, err := RepairVolumes(func(i int) (io.WriteCloser, error) {
		made[i] = new(volume)
		return made[i], nil
	}, asSet(volumes), revs, o)
	out := make([][]byte, total)
	copy(out, volumes)
	for i, v := range made {
		if v == nil {
			continue
		}
		if !v.closed {
			return nil, nil, fmt.Errorf("volume %d is not closed", i)
		}
		out[i] = v.Bytes()
	}
	return out, report, err
}

// volumeCases are sets of volumes, the name of the first, and the names of two
// recovery volumes.
var volumeCases = []struct {
	name    string
	options WriterOptions
	first   string
	want    []string
}{
	{"RAR15", WriterOptions{Format: RAR15, Level: 3, VolumeSize: 9000}, "set.rar", []string{"set%d_2_1.rev", "set%d_2_2.rev"}},
	{"RAR20", WriterOptions{Format: RAR20, Level: 3, VolumeSize: 9000}, "set1.rar", []string{"set1_%d_2_1.rev", "set1_%d_2_2.rev"}},
	{"RAR29", WriterOptions{Format: RAR29, Level: 3, VolumeSize: 9000, PartNames: true}, "set.part1.rar", []string{"set.part1.rev", "set.part2.rev"}},
	{"RAR50", WriterOptions{Format: RAR50, Level: 3, VolumeSize: 9000}, "set.part01.rar", []string{"set.part01.rev", "set.part02.rev"}},
	{
		"RAR50 headers", WriterOptions{Format: RAR50, Level: 1, VolumeSize: 9000, Password: "x", EncryptHeaders: true},
		"set.part1.rar", []string{"set.part1.rev", "set.part2.rev"},
	},
	{
		"RAR29 sizes", WriterOptions{Format: RAR29, Level: 3, VolumeSizes: []int64{6000, 9000, 7000}, PartNames: true, SFX: code(3000)},
		"set.part1.rar", []string{"set.part1.rev", "set.part2.rev"},
	},
	{
		"RAR50 sizes", WriterOptions{Format: RAR50, Level: 3, VolumeSizes: []int64{6000, 9000, 7000}, SFX: code(3000)},
		"set.part1.rar", []string{"set.part1.rev", "set.part2.rev"},
	},
}

// TestRecoveryVolumes makes two recovery volumes for sets of each format, and
// loses every pair of volumes.
func TestRecoveryVolumes(t *testing.T) {
	t.Parallel()
	for _, test := range volumeCases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			whole := archive(t, &test.options, repairSamples())
			names, revs, err := makeRecovery(whole, test.first, 2, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			for i, want := range test.want {
				if test.options.Format < RAR29 {
					want = fmt.Sprintf(want, len(whole))
				}
				if names[i] != want {
					t.Errorf("expected the name %q, got: %q", want, names[i])
				}
			}
			for i := range whole {
				for j := range i + 1 {
					set := slices.Clone(whole)
					set[i], set[j] = nil, nil
					// The recovery volumes can be in any order.
					list := asRecovery(names, revs)
					if i%2 == 0 {
						slices.Reverse(list)
					}
					out, report, err := repairSet(set, len(whole), list, &RepairOptions{Password: test.options.Password})
					if err != nil {
						t.Fatalf("%d and %d: expected no error, got: %v", i, j, err)
					}
					for n, state := range report.Volumes {
						if (state == VolumeRebuilt) != (n == i || n == j) || len(report.Damaged) != 0 {
							t.Errorf("%d and %d: expected only these to be made, got: %+v", i, j, report)
						}
						// Zeros follow a short volume of RAR 1.5 and 2.0, because
						// nothing holds its size.
						if !bytes.Equal(out[n], whole[n]) &&
							(test.options.Format >= RAR29 || !bytes.HasPrefix(out[n], whole[n]) || len(bytes.Trim(out[n][len(whole[n]):], "\x00")) != 0) {
							t.Errorf("%d and %d: expected the original volume %d, got another one", i, j, n)
						}
					}
				}
			}
			set := slices.Clone(whole)
			set[0], set[1], set[2] = nil, nil, nil
			if _, _, err := repairSet(set, len(whole), asRecovery(names, revs), nil); !errors.Is(err, ErrRepair) {
				t.Errorf("expected %v for three volumes, got: %v", ErrRepair, err)
			}
		})
	}
}

// TestDamagedVolumes changes a volume and a recovery volume.
func TestDamagedVolumes(t *testing.T) {
	t.Parallel()
	for _, test := range volumeCases {
		if test.options.Format < RAR29 {
			continue // These have no checksum of a volume.
		}
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			whole := archive(t, &test.options, repairSamples())
			names, revs, err := makeRecovery(whole, test.first, 2, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			revs[0][500] ^= 1
			set := slices.Clone(whole)
			set[1] = bytes.Clone(set[1])
			set[1][300] ^= 1
			out, report, err := repairSet(set, len(whole), asRecovery(names, revs), nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if report.Volumes[1] != VolumeRebuilt || !slices.Equal(report.Damaged, []int{0}) || !report.Verified {
				t.Errorf("expected volume 1 to be made without the recovery volume 0, got: %+v", report)
			}
			if !bytes.Equal(out[1], whole[1]) {
				t.Error("expected the original volume, got another one")
			}
			set[0] = nil
			if _, _, err := repairSet(set, len(whole), asRecovery(names, revs), nil); !errors.Is(err, ErrRepair) {
				t.Errorf("expected %v for two volumes, got: %v", ErrRepair, err)
			}
		})
	}
}

// TestUncheckedVolumes holds that damage which nothing can find is not reported
// as verified. A set of RAR 1.5 has no checksum of a volume.
func TestUncheckedVolumes(t *testing.T) {
	t.Parallel()
	whole := archive(t, &WriterOptions{Format: RAR15, Store: true, VolumeSize: 9000}, repairSamples())
	names, revs, err := makeRecovery(whole, "a.rar", 1, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	_, report, err := repairSet(whole, len(whole), asRecovery(names, revs), nil)
	if err != nil || !report.Verified {
		t.Errorf("expected that the recovery volume confirms the set, got: %+v and %v", report, err)
	}
	set := slices.Clone(whole)
	set[0] = nil
	_, report, err = repairSet(set, len(whole), asRecovery(names, revs), nil)
	if err != nil || report.Verified || report.Volumes[0] != VolumeRebuilt || report.Volumes[1] != VolumeUnchecked {
		t.Errorf("expected a set that is not verified, got: %+v and %v", report, err)
	}
	set = slices.Clone(whole)
	set[1] = bytes.Clone(set[1])
	set[1][4000] ^= 1
	if _, _, err = repairSet(set, len(whole), asRecovery(names, revs), nil); !errors.Is(err, ErrRepair) {
		t.Errorf("expected %v, got: %v", ErrRepair, err)
	}
}

// TestRecoveryVolumeBytes holds the bytes of recovery volumes. rar 7.30 writes
// the same ones for the same volumes, which TestRARLABVolumes compares. The
// time zone does not change them.
func TestRecoveryVolumeBytes(t *testing.T) {
	t.Parallel()
	for i, want := range []string{"380d5b52597f71c6", "039ba132dfb39912", "f7a9afc42f1d1a36", "d0b52b812bc31e8e", "", "790185a94eaca96e", "1b881f103172bdc0"} {
		test := volumeCases[i]
		if test.options.Password != "" {
			continue // The volumes have random numbers.
		}
		w, m, err := newMemoryWriter(&test.options)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for _, f := range repairSamples() {
			out, err := w.CreateHeader(&FileHeader{Name: f.name, Modified: goldenTime(test.options.Format), HostOS: HostUnix, Attributes: 0o644})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if _, err := out.Write(f.data); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		_, revs, err := makeRecovery(m.bytes(), test.first, 3, &RepairOptions{MaxMemory: int64(-i)})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		sum := sha256.Sum256(bytes.Join(revs, nil))
		if got := hex.EncodeToString(sum[:8]); got != want {
			t.Errorf("%s: expected %q, got: %q", test.name, want, got)
		}
	}
}

func TestRecoveryVolumeCount(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ volumes, percent, want int }{
		// As rar 7.30 does it.
		{12, 1, 1}, {12, 8, 1}, {12, 9, 2}, {12, 25, 3}, {12, 26, 4}, {12, 100, 12}, {12, 101, 13}, {12, 1000, 120},
		{42, 10, 5}, {8, 10, 1}, {0, 10, 0}, {5, 0, 0}, {5, -1, 0}, {-1, 10, 0},
	} {
		if got := RecoveryVolumeCount(test.volumes, test.percent); got != test.want {
			t.Errorf("%d volumes, %d percent: expected %d, got: %d", test.volumes, test.percent, test.want, got)
		}
	}
}

func TestRecoveryVolumeErrors(t *testing.T) {
	t.Parallel()
	set := archive(t, &WriterOptions{VolumeSize: 9000}, repairSamples())
	old := archive(t, &WriterOptions{Format: RAR29, VolumeSize: 9000}, repairSamples())
	for _, test := range []struct {
		name    string
		volumes [][]byte
		count   int
		want    error
	}{
		{"no volumes", nil, 1, ErrVolume},
		{"missing", [][]byte{set[0], nil}, 1, ErrVolume},
		{"no archive", [][]byte{noise(500)}, 1, ErrFormat},
		{"none", set, 0, ErrOption},
		{"too many", old, 256 - len(old), ErrOption},
		{"far too many", set, 65536 - len(set), ErrOption},
		{"RAR 1.3", archive(t, &WriterOptions{Format: RAR13, VolumeSize: 9000}, repairSamples()[:1]), 1, ErrUnsupported},
	} {
		if names, _, err := makeRecovery(test.volumes, "a.rar", test.count, nil); !errors.Is(err, test.want) || len(names) != 0 {
			t.Errorf("%s: expected %v and no volumes, got: %q and %v", test.name, test.want, names, err)
		}
	}
	fail := errors.New("no space")
	create := func(string) (io.WriteCloser, error) { return nil, fail }
	if err := CreateRecoveryVolumes(create, "a.rar", asSet(set), 1, nil); !errors.Is(err, fail) {
		t.Errorf("expected %v, got: %v", fail, err)
	}
	names, revs, err := makeRecovery(set, "a.part1.rar", 1, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	oldNames, oldRevs, err := makeRecovery(old, "a.part1.rar", 1, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, test := range []struct {
		name string
		revs []RecoveryVolume
	}{
		{"none", nil},
		{"missing", []RecoveryVolume{{Name: "a.rev"}}},
		{"no recovery volume", asRecovery([]string{"a.rev"}, [][]byte{noise(900)})},
		{"two formats", append(asRecovery(names, revs), asRecovery(oldNames, oldRevs)...)},
	} {
		if _, _, err := repairSet(set, len(set), test.revs, nil); !errors.Is(err, ErrRepair) {
			t.Errorf("%s: expected %v, got: %v", test.name, ErrRepair, err)
		}
	}
	more := append(slices.Clone(set), set[0])
	if _, _, err := repairSet(more, len(more), asRecovery(names, revs), nil); !errors.Is(err, ErrRepair) {
		t.Errorf("expected %v for a volume too many, got: %v", ErrRepair, err)
	}
	broken := asSet(set)
	broken[1].R = brokenReader{broken[1].R, 100, fail}
	if _, err := RepairVolumes(nil, broken, asRecovery(names, revs), nil); !errors.Is(err, fail) {
		t.Errorf("expected %v, got: %v", fail, err)
	}
}

// TestRARLABVolumes compares recovery volumes with the ones of rar, and lets rar
// make volumes again with ours. It skips without rar.
func TestRARLABVolumes(t *testing.T) {
	t.Parallel()
	needRAR(t)
	for _, test := range volumeCases {
		if test.options.Format == RAR20 {
			test.first = "set.rar" // rar does not find the recovery volumes that it makes for set1.rar.
		}
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			whole := archive(t, &test.options, repairSamples())
			dir := t.TempDir()
			volumes := make([]string, len(whole))
			for i, b := range whole {
				volumes[i] = fmt.Sprintf("set.r%02d", i-1)
				if test.options.Format >= RAR29 {
					volumes[i] = fmt.Sprintf("set.part%0*d.rar", len(test.first)-len("set.part.rar"), i+1)
				} else if i == 0 {
					volumes[i] = test.first
				}
				writeFile(t, dir, volumes[i], b)
			}
			args := []string{"-y", test.first}
			if p := test.options.Password; p != "" {
				args = append(args, "-p"+p)
			}
			runRAR(t, dir, append([]string{"rv3"}, args...)...)
			names, revs, err := makeRecovery(whole, test.first, 3, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			for i, name := range names {
				if !bytes.Equal(loadFile(t, dir, name), revs[i]) {
					t.Errorf("%s: expected the bytes of rar, got others", name)
				}
				writeFile(t, dir, name, revs[i])
			}
			for _, i := range []int{1, 2} {
				if err := os.Remove(filepath.Join(dir, volumes[i])); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
			}
			runRAR(t, dir, append([]string{"rc"}, args...)...)
			for _, i := range []int{1, 2} {
				// rar leaves zeros after a volume of RAR 1.5 to 4.x that is shorter
				// than others.
				got := loadFile(t, dir, volumes[i])
				if test.options.Format < RAR50 && len(got) > len(whole[i]) && len(bytes.Trim(got[len(whole[i]):], "\x00")) == 0 {
					got = got[:len(whole[i])]
				}
				if !bytes.Equal(got, whole[i]) {
					t.Errorf("%s: expected the original volume from rar, got another one", volumes[i])
				}
			}
		})
	}
}

// FuzzRepairVolumes changes recovery volumes and volumes. The repair must not
// panic, and must not call a set good that is not.
func FuzzRepairVolumes(f *testing.F) {
	type set struct {
		volumes, revs [][]byte
		names         []string
	}
	sets := make([]set, len(volumeCases))
	for i, test := range volumeCases {
		volumes := archive(f, &test.options, repairSamples())
		names, revs, err := makeRecovery(volumes, test.first, 2, nil)
		if err != nil {
			f.Fatalf("expected no error, got: %v", err)
		}
		sets[i] = set{volumes, revs, names}
		f.Add(uint8(i), uint8(1), uint8(0), uint16(10), uint16(300), byte(1), byte(1))
		f.Add(uint8(i), uint8(0), uint8(1), uint16(8), uint16(20), byte(9), byte(0))
	}
	f.Fuzz(func(t *testing.T, which, lose, hurt uint8, at, at2 uint16, x, y byte) {
		s := sets[int(which)%len(sets)]
		volumes, revs := slices.Clone(s.volumes), slices.Clone(s.revs)
		for i := range volumes {
			if lose>>i&1 != 0 {
				volumes[i] = nil
			}
		}
		rev := bytes.Clone(revs[hurt&1])
		rev[int(at)%len(rev)] ^= x
		revs[hurt&1] = rev
		n := int(hurt>>1) % len(volumes)
		if volumes[n] != nil {
			b := bytes.Clone(volumes[n])
			b[int(at2)%len(b)] ^= y
			volumes[n] = b
		}
		out, report, err := repairSet(volumes, len(volumes), asRecovery(s.names, revs), nil)
		if err != nil || !report.Verified {
			return
		}
		for i := range out {
			if !bytes.HasPrefix(out[i], s.volumes[i]) {
				t.Errorf("volume %d: expected the original one in a verified set, got another one: %+v", i, report)
			}
		}
	})
}
