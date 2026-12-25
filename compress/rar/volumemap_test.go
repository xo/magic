package rar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"testing"
)

// mapNames gives the names that rar gives the volumes of a set.
func mapNames(f Format, volumes [][]byte) []string {
	names := make([]string, len(volumes))
	for i := range names {
		switch {
		case f >= RAR50:
			names[i] = fmt.Sprintf("set.part%d.rar", i+1)
		case i == 0:
			names[i] = "set.rar"
		default:
			names[i] = fmt.Sprintf("set.r%02d", i-1)
		}
	}
	return names
}

func addVolumes(m *VolumeMap, names []string) {
	for _, name := range names {
		m.AddVolume(name, 0)
	}
}

// settle offers what the map needs, and gives the ranges that it places.
func settle(m *VolumeMap, volumes [][]byte) (changed []VolumeRange, err error) {
	for {
		again := false
		for _, r := range m.Needed() {
			b := volumes[r.Volume]
			if r.Offset >= int64(len(b)) {
				continue
			}
			ranges, err := m.Offer(r.Volume, r.Offset, b[r.Offset:min(r.Offset+r.Size, int64(len(b)))])
			changed = append(changed, ranges...)
			if err != nil {
				return changed, err
			}
			again = true
		}
		if !again {
			return changed, nil
		}
	}
}

// collect puts the packed data of each file together.
func collect(m *VolumeMap, volumes [][]byte) map[MappedID][]byte {
	files := make(map[MappedID][]byte)
	for i, b := range volumes {
		for _, s := range m.Place(i, 0, int64(len(b))) {
			if s.Kind != SegmentFile {
				continue
			}
			data := files[s.ID]
			if end := int(s.DataOffset + s.Size); end > len(data) {
				data = append(data, make([]byte, end-len(data))...)
			}
			copy(data[s.DataOffset:], b[s.Offset:s.Offset+s.Size])
			files[s.ID] = data
		}
	}
	return files
}

// checkMapped compares the files of a map with those that made the archive.
func checkMapped(t *testing.T, m *VolumeMap, volumes [][]byte, files []sample) {
	t.Helper()
	packed := collect(m, volumes)
	got := m.Files()
	if len(got) != len(files) {
		t.Fatalf("expected %d files, got: %d", len(files), len(got))
	}
	for i, f := range got {
		if f.Name != files[i].name || !f.Complete || f.Dir != files[i].dir {
			t.Errorf("expected %s to be complete, got: %s %t", files[i].name, f.Name, f.Complete)
			continue
		}
		rc, err := f.Open(bytes.NewReader(packed[f.ID]))
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", f.Name, err)
			continue
		}
		data, err := io.ReadAll(rc)
		if err != nil || !bytes.Equal(data, files[i].data) {
			t.Errorf("%s: expected %d bytes and no error, got: %d and %v", f.Name, len(files[i].data), len(data), err)
		}
	}
}

func storedFiles() []sample {
	return []sample{
		{name: "one", data: noise(3000)},
		{name: "empty"},
		{name: "two", data: words(20)},
		{name: "dir", dir: true},
		{name: "dir/three", data: noise(7000)},
	}
}

func TestVolumeMap(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR15, RAR20, RAR29, RAR50} {
		for i, o := range []WriterOptions{
			{VolumeSize: 900},
			{VolumeSize: 5000},
			{Recovery: 5, Comment: "hello"},
			{VolumeSize: 2000, Password: "secret"},
			{VolumeSize: 2000, Password: "secret", EncryptHeaders: true},
			{VolumeSize: 2000, Password: "secret", BLAKE2sp: true},
		} {
			o.Format, o.Store = format, true
			if format < RAR29 && o.Password != "" || format < RAR50 && o.BLAKE2sp || format < RAR20 && o.Recovery != 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s %d", formatName(format), i), func(t *testing.T) {
				t.Parallel()
				volumes := archive(t, &o, storedFiles())
				m := NewVolumeMap(&ReaderOptions{Password: o.Password})
				addVolumes(m, mapNames(format, volumes))

				// The pieces come in any order. A piece is offered only if the
				// map cannot place all of it.
				var pieces []VolumeRange
				total := 0
				for i, b := range volumes {
					total += len(b)
					for off := 0; off < len(b); off += 100 {
						pieces = append(pieces, VolumeRange{Volume: i, Offset: int64(off), Size: int64(min(100, len(b)-off))})
					}
				}
				rand.New(rand.NewPCG(uint64(i), 9)).Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
				var changed []VolumeRange
				for _, p := range pieces {
					if !slices.ContainsFunc(m.Place(p.Volume, p.Offset, p.Size), func(s Segment) bool { return s.Kind == SegmentUnknown }) {
						continue
					}
					ranges, err := m.Offer(p.Volume, p.Offset, volumes[p.Volume][p.Offset:p.Offset+p.Size])
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					changed = append(changed, ranges...)
				}
				ranges, err := settle(m, volumes)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				changed = append(changed, ranges...)
				checkMapped(t, m, volumes, storedFiles())

				// The names are right, so the place of each byte is told once.
				sum := 0
				for _, r := range changed {
					sum += int(r.Size)
				}
				if sum != total {
					t.Errorf("expected changes of %d bytes, got: %d", total, sum)
				}
				for i, b := range volumes {
					v := m.Volume(i)
					if v.Position != int64(i) || v.Size != int64(len(b)) && v.Size != -1 {
						t.Errorf("expected position %d and size %d, got: %+v", i, len(b), v)
					}
				}
			})
		}
	}
}

// TestVolumeMapRars compares the map of a set of WinRAR with the one of rars.
func TestVolumeMapRars(t *testing.T) {
	t.Parallel()
	volumes := readTestdata(t, "rar5-volumes.part1.rar", "rar5-volumes.part2.rar", "rar5-volumes.part3.rar")
	m := NewVolumeMap(nil)
	addVolumes(m, make([]string, 3))
	var got []VolumeRange
	for _, i := range []int{2, 0, 1} {
		changed, err := m.Offer(i, 0, volumes[i])
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		got = append(got, changed...)
	}
	if expected := []VolumeRange{{2, 0, 151}, {2, 1706, 8}, {0, 0, 1885}, {1, 0, 1885}, {2, 151, 1555}}; !slices.Equal(got, expected) {
		t.Errorf("expected changes %v, got: %v", expected, got)
	}
	id := MappedID{Volume: 0, Offset: 24}
	for i, expected := range [][]Segment{
		{{Kind: SegmentHeader, Size: 150}, {Kind: SegmentFile, Offset: 150, Size: 1727, ID: id}, {Kind: SegmentHeader, Offset: 1877, Size: 171}},
		{{Kind: SegmentHeader, Size: 151}, {Kind: SegmentFile, Offset: 151, Size: 1726, ID: id, DataOffset: 1727}, {Kind: SegmentHeader, Offset: 1877, Size: 171}},
		{{Kind: SegmentHeader, Size: 151}, {Kind: SegmentFile, Offset: 151, Size: 1555, ID: id, DataOffset: 3453}, {Kind: SegmentHeader, Offset: 1706, Size: 8}},
	} {
		if got := m.Place(i, 0, int64(len(volumes[i]))); !slices.Equal(got, expected) {
			t.Errorf("volume %d: expected %+v, got: %+v", i, expected, got)
		}
	}
	files := m.Files()
	if len(files) != 1 {
		t.Fatalf("expected 1 file, got: %d", len(files))
	}
	const hash = "f9dbf7f2d40d4283cd39426d3c96899c3e98e93f99fd5b0566c4ed2de0d3d61b"
	if f := files[0]; f.Name != "payload.bin" || f.UnpackedSize != 5000 || f.PackedSize != 5008 || hex.EncodeToString(f.BLAKE2sp) != hash {
		t.Errorf("expected payload.bin of 5000 bytes, got: %+v", f.FileHeader)
	}
}

// TestVolumeMapNames gives two volumes the wrong names. The end headers correct
// them.
func TestVolumeMapNames(t *testing.T) {
	t.Parallel()
	volumes := archive(t, &WriterOptions{Format: RAR29, Store: true, VolumeSize: 2000}, storedFiles())
	names := mapNames(RAR29, volumes)
	names[1], names[2] = names[2], names[1]
	m := NewVolumeMap(nil)
	addVolumes(m, names)
	const end = 20 // The size of an end header.
	for i, b := range volumes {
		if _, err := m.Offer(i, 0, b[:len(b)-end]); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	if got := m.Volume(1).Position; got != 2 {
		t.Errorf("expected position 2 from the name, got: %d", got)
	}
	if _, err := settle(m, volumes); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if got := m.Volume(1).Position; got != 1 {
		t.Errorf("expected position 1 from the end header, got: %d", got)
	}
	checkMapped(t, m, volumes, storedFiles())
}

func TestVolumeMapNameIndex(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		index int64
		part  bool
	}{
		{"a.rar", 0, false},
		{"a.EXE", 0, false},
		{"a.r00", 1, false},
		{"a.R99", 100, false},
		{"a.s00", 101, false},
		{"a.z99", 900, false},
		{"a.q00", -1, false},
		{"a.r0x", -1, false},
		{"a.part1.rar", 0, true},
		{"dir/a.PART012.RAR", 11, true},
		{"a.part0.rar", -1, true},
		{"a.partx.rar", 0, false},
		{"a.part99999999999999999999.rar", -1, true},
		{"a.zip", -1, false},
		{"", -1, false},
	} {
		if index, part := nameIndex(test.name); index != test.index || part != test.part {
			t.Errorf("%s: expected %d %t, got: %d %t", test.name, test.index, test.part, index, part)
		}
	}
}

// TestVolumeMapDamage offers a damaged header, and then a good one.
func TestVolumeMapDamage(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR15, RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			volumes := archive(t, &WriterOptions{Format: format, Store: true, VolumeSize: 2000}, storedFiles())
			m := NewVolumeMap(nil)
			addVolumes(m, mapNames(format, volumes))
			bad := bytes.Clone(volumes[1])
			at := bytes.Index(bad, []byte("one"))
			bad[at] ^= 1
			_, err := m.Offer(1, 0, bad)
			var e *MapError
			if !errors.As(err, &e) || !errors.Is(err, ErrFormat) || e.Final || e.Volume != 1 || e.Offset >= int64(at) {
				t.Fatalf("expected a fault in volume 1 before %d, got: %v", at, err)
			}
			if _, err := m.Offer(0, 0, volumes[0]); err != nil {
				t.Errorf("expected no error for another volume, got: %v", err)
			}
			if err := m.Err(); !errors.Is(err, ErrFormat) {
				t.Errorf("expected ErrFormat, got: %v", err)
			}
			if _, err := m.Offer(1, 0, volumes[1]); err != nil {
				t.Errorf("expected no error after the repair, got: %v", err)
			}
			if _, err := settle(m, volumes); err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
			checkMapped(t, m, volumes, storedFiles())
		})
	}
}

func TestVolumeMapPassword(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			volumes := archive(t, &WriterOptions{Format: format, Store: true, VolumeSize: 4000, Password: "secret", EncryptHeaders: true}, storedFiles())
			m := NewVolumeMap(nil)
			for i, name := range mapNames(format, volumes) {
				m.AddVolume(name, int64(len(volumes[i])))
			}
			if _, err := settle(m, volumes); !errors.Is(err, ErrPassword) {
				t.Fatalf("expected ErrPassword, got: %v", err)
			}
			// RAR 3 has no check of the password, so the next header tells.
			_, err := m.SetPassword("wrong")
			if err == nil {
				_, err = settle(m, volumes)
			}
			if !errors.Is(err, ErrWrongPassword) {
				t.Errorf("expected ErrWrongPassword, got: %v", err)
			}
			if _, err := m.SetPassword("secret"); err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
			if _, err := settle(m, volumes); err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
			checkMapped(t, m, volumes, storedFiles())
		})
	}
}

func TestVolumeMapErrors(t *testing.T) {
	t.Parallel()
	files := storedFiles()
	stored := func(f Format) [][]byte { return archive(t, &WriterOptions{Format: f, Store: true}, files) }
	set := archive(t, &WriterOptions{Store: true, VolumeSize: 4000}, files)
	for _, test := range []struct {
		name    string
		volumes [][]byte
		err     error
	}{
		{"packed", archive(t, nil, sampleFiles()), ErrUnsupported},
		{"packed rar15", archive(t, &WriterOptions{Format: RAR15}, sampleFiles()), ErrUnsupported},
		{"solid", archive(t, &WriterOptions{Solid: true}, sampleFiles()), ErrUnsupported},
		{"rar13", stored(RAR13), ErrUnsupported},
		{"cipher of rar20", archive(t, &WriterOptions{Format: RAR20, Store: true, Password: "x"}, files), ErrUnsupported},
		{"two formats", [][]byte{stored(RAR50)[0], stored(RAR29)[0]}, ErrVolume},
		{"a volume twice", [][]byte{set[0], set[0]}, ErrVolume},
		{"no archive", [][]byte{noise(100)}, ErrFormat},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			m := NewVolumeMap(&ReaderOptions{Password: "x"})
			addVolumes(m, make([]string, len(test.volumes)))
			_, err := settle(m, test.volumes)
			var e *MapError
			if !errors.Is(err, test.err) || !errors.As(err, &e) || !e.Final {
				t.Errorf("expected a final %v, got: %v", test.err, err)
			}
			if m.Needed() != nil || !errors.Is(m.Err(), test.err) {
				t.Errorf("expected a map that needs nothing, got: %v and %v", m.Needed(), m.Err())
			}
		})
	}

	t.Run("text", func(t *testing.T) {
		t.Parallel()
		err := &MapError{Volume: 2, Offset: 40, Err: ErrFormat}
		if exp := ErrFormat.Error() + " (in volume 2, at offset 40)"; err.Error() != exp {
			t.Errorf("expected %q, got: %q", exp, err.Error())
		}
	})
	t.Run("size", func(t *testing.T) {
		t.Parallel()
		m := NewVolumeMap(nil)
		m.AddVolume("", 100)
		if _, err := m.Offer(0, 0, set[0]); !errors.Is(err, ErrFormat) {
			t.Errorf("expected ErrFormat, got: %v", err)
		}
		if _, err := m.Offer(0, -1, set[0]); !errors.Is(err, ErrFormat) {
			t.Errorf("expected ErrFormat for a negative offset, got: %v", err)
		}
	})
	t.Run("open", func(t *testing.T) {
		t.Parallel()
		m := NewVolumeMap(nil)
		m.AddVolume("", 0)
		if _, err := m.Offer(0, 0, set[0]); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		mapped := m.Files()
		if _, err := mapped[len(mapped)-1].Open(bytes.NewReader(nil)); !errors.Is(err, ErrVolume) {
			t.Errorf("expected ErrVolume, got: %v", err)
		}
		rc, err := mapped[0].Open(bytes.NewReader(make([]byte, mapped[0].PackedSize)))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := io.ReadAll(rc); !errors.Is(err, ErrChecksum) {
			t.Errorf("expected ErrChecksum, got: %v", err)
		}
	})
}

// FuzzVolumeMap offers any bytes to two volumes, each in two pieces.
func FuzzVolumeMap(f *testing.F) {
	for _, format := range []Format{RAR15, RAR29, RAR50} {
		o := &WriterOptions{Format: format, Store: true, VolumeSize: 4000}
		volumes := archive(f, o, storedFiles())
		f.Add(volumes[0], volumes[1], uint16(50))
	}
	f.Fuzz(func(t *testing.T, a, b []byte, cut uint16) {
		// A password makes each run slow, so the fuzzer has none.
		m := NewVolumeMap(nil)
		volumes := [][]byte{a, b}
		addVolumes(m, []string{"a.rar", "a.r00"})
		for i, v := range volumes {
			at := min(int(cut), len(v))
			_, _ = m.Offer(i, int64(at), v[at:])
			_, _ = m.Offer(i, 0, v[:at])
		}
		_, _ = settle(m, volumes)
		for i, v := range m.volumes {
			held := 0
			for _, r := range v.held {
				held += len(r.b)
			}
			if held > len(volumes[i]) {
				t.Errorf("expected at most %d held bytes, got: %d", len(volumes[i]), held)
			}
			pos := int64(0)
			for _, s := range m.Place(i, 0, 1<<40) {
				if s.Offset != pos || s.Size <= 0 {
					t.Fatalf("expected a segment at %d, got: %+v", pos, s)
				}
				pos += s.Size
			}
			if pos != 1<<40 {
				t.Errorf("expected segments up to %d, got: %d", int64(1)<<40, pos)
			}
		}
		for _, file := range m.Files() {
			if rc, err := file.Open(bytes.NewReader(a)); err == nil {
				_, _ = io.Copy(io.Discard, rc)
			}
		}
	})
}

// TestVolumeMapAlone maps an archive that is no volume. Its main header says that
// no volume follows it, and an end header without a number changes nothing.
func TestVolumeMapAlone(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR15, RAR20, RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			b := archive(t, &WriterOptions{Format: format, Store: true}, storedFiles())[0]
			m := NewVolumeMap(nil)
			id := m.AddVolume("only.rar", -1)
			if _, err := m.Offer(id, 0, b); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if v := m.Volume(id); !v.Last || v.Position != 0 {
				t.Errorf("expected the last volume at position 0, got: %+v", v)
			}
		})
	}
}
