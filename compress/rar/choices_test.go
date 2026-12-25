package rar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// choice is a set of options that rar has as switches, and what it changes in
// an archive (D76).
type choice struct {
	name    string
	options WriterOptions
	formats []Format
	// header changes the header of a file.
	header func(i int, h *FileHeader)
	// check looks at the archive.
	check func(t *testing.T, o *WriterOptions, r *Reader, volumes [][]byte)
}

// module stands for the program of an archive that extracts itself.
var module = append([]byte("#!/bin/sh\nexit 1\n"), noise(3000)...)

func choices() []choice {
	from20 := []Format{RAR20, RAR29, RAR50, RAR70}
	from50 := []Format{RAR50, RAR70}
	all := []Format{RAR13, RAR15, RAR20, RAR29, RAR50, RAR70}
	in29 := []Format{RAR29}
	storeText := func(_ int, h *FileHeader) { h.Store = strings.HasSuffix(h.Name, ".txt") }
	startAt := func(starts ...int) func(int, *FileHeader) {
		return func(i int, h *FileHeader) { h.SolidStart = slices.Contains(starts, i) }
	}
	list := []choice{ //nolint:prealloc // the length is known only after the list
		{name: "store some", formats: all, header: storeText, check: checkStored(0, 7)},
		{name: "store some solid", options: WriterOptions{Solid: true, Level: 1}, formats: from20, header: storeText, check: checkStored(0, 7)},
		{name: "store some password", options: WriterOptions{Password: "sesame", Level: 1}, formats: all, header: storeText, check: checkStored(0, 7)},
		{
			name: "store some solid volumes", options: WriterOptions{Solid: true, VolumeSize: 9000, Password: "sesame"},
			formats: from20, header: storeText, check: checkStored(0, 7),
		},
		{name: "store all", options: WriterOptions{Solid: true}, formats: from20, header: func(_ int, h *FileHeader) { h.Store = true }},
		{name: "groups", options: WriterOptions{Solid: true, Level: 1}, formats: from20, header: startAt(0, 4, 7), check: checkGroups(0, 4, 7)},
		{name: "groups of one", options: WriterOptions{Solid: true}, formats: from20, header: func(_ int, h *FileHeader) { h.SolidStart = true }, check: checkGroups(0, 1, 2, 4, 5, 6, 7)},
		{name: "groups without solid", options: WriterOptions{Level: 1}, formats: all, header: startAt(4)},
		{
			name: "groups password headers", options: WriterOptions{Solid: true, Password: "sesame", EncryptHeaders: true},
			formats: from20[1:], header: startAt(4, 6), check: checkGroups(0, 4, 6),
		},
		{
			name: "groups and stored", options: WriterOptions{Solid: true}, formats: from20,
			header: func(i int, h *FileHeader) { h.SolidStart, h.Store = i == 4 || i == 7, i == 4 || i == 5 },
			check:  checkStored(4, 5),
		},
		{name: "solid by volume", options: WriterOptions{Solid: true, SolidByVolume: true, VolumeSize: 9000}, formats: from20, check: checkByVolume},
		{name: "solid by volume in one piece", options: WriterOptions{Solid: true, SolidByVolume: true}, formats: from20, check: checkGroups(0)},
		{name: "volumes of many sizes", options: WriterOptions{Level: 1, VolumeSizes: []int64{3000, 12000, 700, 5000}}, formats: all[1:]},
		{name: "volumes of many sizes stored", options: WriterOptions{Store: true, VolumeSizes: []int64{9000, 1000, 40000}}, formats: all[1:]},
		{name: "volumes of many sizes recovery", options: WriterOptions{Store: true, Recovery: 10, VolumeSizes: []int64{9000, 1000, 40000}}, formats: from50},
		{
			name: "hash only", options: WriterOptions{Level: 1, BLAKE2sp: true, NoCRC32: true}, formats: from50, check: checkHashOnly,
		},
		{
			name: "hash only volumes", options: WriterOptions{BLAKE2sp: true, NoCRC32: true, Password: "sesame", VolumeSize: 4000}, formats: from50,
			check: checkHashOnly,
		},
		{
			name: "volume names", options: WriterOptions{Level: 1, VolumeSize: 9000, Comment: "a comment", Created: sampleTime, VolumeName: volumeName},
			formats: from50, check: checkVolumeNames,
		},
		{
			name: "volume comment headers", options: WriterOptions{Level: 1, VolumeSize: 9000, Comment: "a comment", Password: "sesame", EncryptHeaders: true},
			formats: from50,
		},
		{name: "quick open large", options: WriterOptions{QuickOpen: true, QuickOpenAbove: 4096, Name: "a.rar"}, formats: from50, check: checkQuickOpen},
		{name: "quick open none", options: WriterOptions{QuickOpen: true, QuickOpenAbove: 1 << 30, Comment: "a comment", Recovery: 5}, formats: from50, check: checkQuickOpen},
		{name: "program", options: WriterOptions{Level: 1, SFX: module}, formats: all[1:]},
		{name: "program password", options: WriterOptions{Password: "sesame", EncryptHeaders: true, SFX: module}, formats: from20[1:]},
		{name: "program recovery", options: WriterOptions{Store: true, Recovery: 20, SFX: module}, formats: from20},
		{name: "program quick open", options: WriterOptions{QuickOpen: true, SFX: module}, formats: from50, check: checkQuickOpen},
		{name: "program volumes", options: WriterOptions{Level: 1, SFX: module, VolumeSizes: []int64{5000, 8000}}, formats: all[1:]},
		{name: "program volumes recovery", options: WriterOptions{Level: 1, SFX: module, VolumeSize: 9000, Recovery: 5}, formats: from50},
		{name: "ppmd", options: WriterOptions{Coding: CodingPPMd}, formats: in29},
		{name: "part names", options: WriterOptions{Level: 1, VolumeSize: 9000, PartNames: true}, formats: from20[1:]},
		{name: "ppmd volumes", options: WriterOptions{Coding: CodingPPMd, Solid: true, VolumeSize: 9000}, formats: in29},
		{name: "lz", options: WriterOptions{Coding: CodingLZ, Level: 5}, formats: in29},
		{name: "no filter", options: WriterOptions{Filter: Filter{Kind: FilterNone}}, formats: all},
		{name: "itanium", options: WriterOptions{Filter: Filter{Kind: FilterItanium}}, formats: in29},
		{name: "audio", options: WriterOptions{Filter: Filter{Kind: FilterAudio, Channels: 2}, VolumeSize: 9000}, formats: in29},
		{name: "delta", options: WriterOptions{Filter: Filter{Kind: FilterDelta, Channels: 2}, VolumeSize: 9000}, formats: from20[1:]},
		{name: "x86", options: WriterOptions{Filter: Filter{Kind: FilterE8E9}}, formats: from20[1:]},
		{name: "arm", options: WriterOptions{Filter: Filter{Kind: FilterARM}}, formats: from50},
		{
			name: "dictionary of RAR 7", options: WriterOptions{Dictionary: 6 << 20, Solid: true}, formats: from50[1:],
			check: func(t *testing.T, _ *WriterOptions, r *Reader, _ [][]byte) {
				t.Helper()
				if got := r.Files[0].Dictionary; got != 6<<20 {
					t.Errorf("expected a dictionary of %d bytes, got: %d", 6<<20, got)
				}
			},
		},
	}
	// The record of the headers of each volume, with everything that changes
	// its place.
	for i, o := range []WriterOptions{
		{Level: 1, VolumeSize: 9000},
		{Store: true, VolumeSize: 700},
		{Store: true, VolumeSize: 9000, Recovery: 7},
		{Level: 1, VolumeSize: 6000, Password: "sesame", EncryptHeaders: true, Comment: "a comment"},
		{Store: true, VolumeSizes: []int64{20000, 25001, 15000, 40000}, Password: "sesame", EncryptHeaders: true, Recovery: 30},
		{Solid: true, VolumeSize: 9000, QuickOpenAbove: 4096, Recovery: 3},
		{VolumeSize: 9000, SFX: module, QuickOpenAbove: 100, VolumeName: volumeName},
	} {
		o.QuickOpen = true
		list = append(list, choice{name: fmt.Sprintf("quick open volumes %d", i), options: o, formats: from50, check: checkQuickOpen})
	}
	return list
}

func volumeName(i int) string { return fmt.Sprintf("set.part%d.rar", i+1) }

// eachChoice runs a test for each choice and format.
func eachChoice(t *testing.T, run func(t *testing.T, c choice, o *WriterOptions, volumes [][]byte)) {
	t.Helper()
	for _, c := range choices() {
		for _, format := range c.formats {
			t.Run(formatName(format)+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				sampled(t)
				o := c.options
				o.Format = format
				run(t, c, &o, c.archive(t, &o))
			})
		}
	}
}

// archive writes the sample files with the choice.
func (c *choice) archive(t testing.TB, o *WriterOptions) [][]byte {
	t.Helper()
	w, m, err := newMemoryWriter(o)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for i, f := range sampleFiles() {
		h := &FileHeader{Name: f.name, Dir: f.dir, Modified: sampleTime, HostOS: HostUnix, Attributes: 0o644}
		if f.dir {
			h.Attributes = 0o755
		}
		if c.header != nil {
			c.header(i, h)
		}
		out, err := w.CreateHeader(h)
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
	return m.bytes()
}

// TestChoices reads archives with each choice, in the order of the files and
// against it.
func TestChoices(t *testing.T) {
	t.Parallel()
	eachChoice(t, func(t *testing.T, c choice, o *WriterOptions, volumes [][]byte) {
		t.Helper()
		for i, b := range volumes {
			most := o.VolumeSize
			if n := len(o.VolumeSizes); n != 0 {
				most = o.VolumeSizes[min(i, n-1)]
			}
			if most != 0 && int64(len(b)) > most {
				t.Errorf("volume %d: expected at most %d bytes, got: %d", i, most, len(b))
			}
		}
		if len(o.SFX) != 0 {
			if !bytes.HasPrefix(volumes[0], o.SFX) {
				t.Error("expected the program before the archive, got something else")
			}
			if r, err := open(volumes, &ReaderOptions{Password: o.Password}); err != nil || r.SFXSize != int64(len(o.SFX)) {
				t.Fatalf("expected a program of %d bytes, got: %+v, %v", len(o.SFX), r, err)
			}
			// Without the program, the archive is whole.
			volumes[0] = volumes[0][len(o.SFX):]
		}
		r, err := open(volumes, &ReaderOptions{Password: o.Password})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if r.Solid != o.Solid || r.More || r.Truncated || r.SFXSize != 0 {
			t.Errorf("expected solid %v, got: %+v", o.Solid, r)
		}
		if comment, err := r.ReadComment(); err != nil || comment != o.Comment {
			t.Errorf("expected comment %q, got: %q, %v", o.Comment, comment, err)
		}
		files := sampleFiles()
		if len(r.Files) != len(files) {
			t.Fatalf("expected %d files, got: %d", len(files), len(r.Files))
		}
		read := func(i int) {
			f := r.Files[i]
			if data, err := readFile(f); f.Name != files[i].name || err != nil || !bytes.Equal(data, files[i].data) {
				t.Errorf("%s: expected its %d bytes, got: %d bytes of %s, %v", files[i].name, len(files[i].data), len(data), f.Name, err)
			}
		}
		for i := range files {
			read(i)
		}
		for i := range files {
			read(len(files) - 1 - i)
		}
		if c.check != nil {
			c.check(t, o, r, volumes)
		}
	})
}

// checkStored checks that these files are stored, and no others. A packer
// can store a file that does not get smaller too.
func checkStored(stored ...int) func(*testing.T, *WriterOptions, *Reader, [][]byte) {
	return func(t *testing.T, _ *WriterOptions, r *Reader, _ [][]byte) {
		t.Helper()
		for _, i := range []int{0, 4, 5, 7} {
			f := r.Files[i]
			want := slices.Contains(stored, i)
			if got := !f.coder.coded(); got != want && (want || f.Name != "noise") {
				t.Errorf("%s: expected stored %v, got: %v", f.Name, want, got)
			}
		}
	}
}

// checkGroups checks that these files start a stream, and no others.
func checkGroups(starts ...int) func(*testing.T, *WriterOptions, *Reader, [][]byte) {
	return func(t *testing.T, _ *WriterOptions, r *Reader, _ [][]byte) {
		t.Helper()
		var got []int
		for i, f := range r.Files {
			if f.UnpackedSize > 0 && !f.Solid && f.coder.coded() {
				got = append(got, i)
			}
		}
		want := slices.DeleteFunc(slices.Clone(starts), func(i int) bool {
			return r.Files[i].UnpackedSize == 0 || !r.Files[i].coder.coded()
		})
		// The formats before RAR 5 also start again after a file that they had
		// to store.
		if !slices.Equal(got, want) && r.Format >= RAR50 || len(got) < len(want) {
			t.Errorf("expected starts at %v, got: %v", want, got)
		}
	}
}

// checkByVolume checks that a volume starts a stream after the end of the file
// from the volume before.
func checkByVolume(t *testing.T, _ *WriterOptions, r *Reader, volumes [][]byte) {
	t.Helper()
	starts := 0
	for i, f := range r.Files {
		if i > 0 && f.UnpackedSize > 0 && !f.Solid {
			starts++
			if len(r.Files[i-1].parts) < 2 && r.Format >= RAR50 && r.Files[i-1].UnpackedSize > 0 {
				t.Errorf("%s: expected no new stream inside a volume, got one", f.Name)
			}
		}
	}
	if starts == 0 {
		t.Errorf("expected new streams in %d volumes, got: none", len(volumes))
	}
}

func checkHashOnly(t *testing.T, _ *WriterOptions, r *Reader, _ [][]byte) {
	t.Helper()
	for _, f := range r.Files {
		if f.HasCRC32 || len(f.BLAKE2sp) != 32 {
			t.Errorf("%s: expected only a hash, got: CRC32 %v, hash %x", f.Name, f.HasCRC32, f.BLAKE2sp)
		}
	}
}

func checkVolumeNames(t *testing.T, _ *WriterOptions, _ *Reader, volumes [][]byte) {
	t.Helper()
	for i, b := range volumes {
		if !bytes.Contains(b, []byte(volumeName(i))) {
			t.Errorf("volume %d: expected the name %q, got: none", i, volumeName(i))
		}
	}
}

// checkQuickOpen checks the copies of the headers in each volume.
func checkQuickOpen(t *testing.T, o *WriterOptions, r *Reader, volumes [][]byte) {
	t.Helper()
	for i, b := range volumes {
		at := max(bytes.Index(b, []byte(sig50)), 0)
		p := parser50{source: source{r: bytes.NewReader(b), sfx: int64(at), size: int64(len(b) - at)}, opts: &r.opts, cache: &r.cache}
		v, err := p.parse()
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		want := 0
		for _, f := range v.files {
			if o.QuickOpenAbove == 0 || f.size > o.QuickOpenAbove {
				want++
			}
		}
		var records []byte
		for _, s := range v.services {
			if s.name != "QO" {
				continue
			}
			st, err := (&coder50{r: r, first: s, last: s}).open(&File{r: r, parts: []part{{r: bytes.NewReader(b), off: s.off, size: s.size}}}, new(session))
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if records, err = io.ReadAll(st); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		if got := countRecords(t, records); got != want {
			t.Errorf("volume %d: expected %d copies of headers, got: %d", i, want, got)
		}
	}
}

// countRecords counts the copies of the headers of files in a quick-open
// record.
func countRecords(t *testing.T, b []byte) int {
	t.Helper()
	n := 0
	for len(b) > 4 {
		size, k := vintAt(b[4:])
		if size == 0 {
			break
		}
		record := b[4+k:][:size]
		b = b[4+k+int(size):]
		_, k = vintAt(record)
		_, m := vintAt(record[k:])
		_, o := vintAt(record[k+m:])
		header := record[k+m+o:]
		if bytes.Contains(header, []byte("CMT")) {
			continue
		}
		n++
	}
	return n
}

func vintAt(b []byte) (v uint64, n int) {
	for i, c := range b {
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

// TestRARLABChoices lets rar of RARLAB read the archives of TestChoices. It
// skips without rar.
func TestRARLABChoices(t *testing.T) {
	t.Parallel()
	needRAR(t)
	eachChoice(t, func(t *testing.T, _ choice, o *WriterOptions, volumes [][]byte) {
		t.Helper()
		dir := t.TempDir()
		name := "a.rar"
		if len(volumes) == 1 {
			writeFile(t, dir, name, volumes[0])
		} else {
			parts := o.Format >= RAR50 || o.PartNames
			if parts {
				name = "a.part01.rar"
			}
			for i, b := range volumes {
				switch {
				case parts:
					writeFile(t, dir, fmt.Sprintf("a.part%02d.rar", i+1), b)
				case i == 0:
					writeFile(t, dir, name, b)
				default:
					writeFile(t, dir, fmt.Sprintf("a.r%02d", i-1), b)
				}
			}
		}
		args := []string{"-y"}
		if o.Password != "" {
			args = append(args, "-p"+o.Password)
		}
		runRAR(t, dir, slices.Concat([]string{"t"}, args, []string{name})...)
		runRAR(t, dir, slices.Concat([]string{"x"}, args, []string{name, "out/"})...)
		for _, f := range sampleFiles() {
			if f.dir {
				continue
			}
			if !bytes.Equal(loadFile(t, dir, "out/"+f.name), f.data) {
				t.Errorf("%s: expected its data from rar, got other data", f.name)
			}
		}
	})
}

// TestReadRARLABChoices reads the archives that rar of RARLAB makes with its
// switches for the same choices. It skips without rar.
func TestReadRARLABChoices(t *testing.T) {
	t.Parallel()
	needRAR(t)
	for _, test := range []struct {
		switches string
		// starts is the number of solid streams, or 0 to not count them.
		starts int
		check  func(r *Reader) bool
	}{
		{"-s", 1, func(r *Reader) bool { return r.Solid }},
		{"-s2", 2, func(r *Reader) bool { return r.Solid }},
		{"-se", 3, func(r *Reader) bool { return r.Solid }},
		{"-s -mstxt", 1, func(r *Reader) bool { return r.Solid }},
		{"-s -sv -v9k", 0, func(r *Reader) bool { return r.Volume }},
		{"-v5k -v12k -v3000b -qo+", 0, func(r *Reader) bool { return r.Volume }},
		{"-htb", 0, func(r *Reader) bool { return len(r.Files[0].BLAKE2sp) == 32 && !r.Files[0].HasCRC32 }},
		{"-mc2d+ -mce-", 0, nil},
	} {
		t.Run(test.switches, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			args := append([]string{"a", "-y", "-ds", "-tsm1"}, strings.Fields(test.switches)...)
			args = append(args, "a.rar")
			files := slices.DeleteFunc(sampleFiles(), func(f sample) bool { return f.dir || len(f.data) < 2 || strings.Contains(f.name, "/") })
			for _, f := range files {
				writeFile(t, dir, f.name, f.data)
				args = append(args, f.name)
			}
			runRAR(t, dir, args...)
			names, err := filepath.Glob(filepath.Join(dir, "a.*rar"))
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			slices.Sort(names)
			volumes := make([][]byte, len(names))
			for i, name := range names {
				volumes[i] = loadFile(t, dir, filepath.Base(name))
			}
			r, err := open(volumes, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if test.check != nil && !test.check(r) || len(r.Files) != len(files) {
				t.Errorf("expected %d files with the choice, got: %+v", len(files), r)
			}
			starts := 0
			for _, f := range r.Files {
				if f.coder.coded() && !f.Solid {
					starts++
				}
				i := slices.IndexFunc(files, func(s sample) bool { return s.name == f.Name })
				if data, err := readFile(f); i < 0 || err != nil || !bytes.Equal(data, files[i].data) {
					t.Errorf("%s: expected its data, got: %d bytes, %v", f.Name, len(data), err)
				}
			}
			if test.starts != 0 && starts != test.starts {
				t.Errorf("expected %d solid streams, got: %d", test.starts, starts)
			}
		})
	}
}

// TestSFXRepair checks what a recovery record protects of an archive with a
// program before it. It skips without rar.
func TestSFXRepair(t *testing.T) {
	t.Parallel()
	needRAR(t)
	for _, format := range []Format{RAR20, RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			data := noise(60000)
			b := archive(t, &WriterOptions{Format: format, Store: true, Recovery: 20, SFX: module}, []sample{{name: "noise", data: data}})[0]
			whole := bytes.Clone(b)
			for i := range 500 {
				b[len(module)+20000+i] ^= 0x55
				b[1000+i] ^= 0x55
			}
			dir := t.TempDir()
			writeFile(t, dir, "a.rar", b)
			// For the older formats, rar gives an error after a repair too.
			cmd := exec.Command("rar", "r", "-y", "a.rar")
			cmd.Dir = dir
			_ = cmd.Run()
			// rar changes the record itself (D75), and pads it.
			got := loadFile(t, dir, "fixed.a.rar")
			r, err := open([][]byte{whole}, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if n := r.SFXSize + r.RecoveryOffset; int64(len(got)) < n || !bytes.Equal(got[:n], whole[:n]) {
				t.Error("expected the program and the archive after the repair, got something else")
			}
		})
	}
}

func TestChoiceErrors(t *testing.T) {
	t.Parallel()
	for _, o := range []WriterOptions{
		{Coding: CodingPPMd},
		{Coding: CodingLZ, Format: RAR20},
		{Coding: CodingPPMd + 1, Format: RAR29},
		{Coding: CodingPPMd, Format: RAR29, Store: true},
		{Filter: Filter{Kind: FilterAudio + 1}},
		{Filter: Filter{Kind: FilterE8}, Store: true},
		{Filter: Filter{Kind: FilterE8}, Solid: true},
		{Filter: Filter{Kind: FilterE8}, Format: RAR20},
		{Filter: Filter{Kind: FilterARM}, Format: RAR29},
		{Filter: Filter{Kind: FilterItanium}},
		{Filter: Filter{Kind: FilterRGB, Width: 3}},
		{Filter: Filter{Kind: FilterDelta}},
		{Filter: Filter{Kind: FilterDelta, Channels: 33}},
		{Filter: Filter{Kind: FilterDelta, Channels: 33}, Format: RAR29},
		{Filter: Filter{Kind: FilterRGB, Width: 4}, Format: RAR29},
		{NoCRC32: true},
		{QuickOpenAbove: 1},
		{QuickOpenAbove: -1, QuickOpen: true},
		{Solid: true, SolidByVolume: true, Format: RAR15},
		{VolumeName: volumeName},
		{VolumeName: volumeName, VolumeSize: 9999, Format: RAR29},
		{VolumeSizes: []int64{1000, 0}},
		{VolumeSizes: []int64{1000}, VolumeSize: 1000},
		{SFX: []byte("a" + sig50 + "b")},
		{SFX: []byte(sig15), Format: RAR29},
		{SFX: make([]byte, sfxScan+1)},
		{SFX: module, Format: RAR13},
		{PartNames: true},
		{PartNames: true, Format: RAR20, VolumeSize: 9999},
	} {
		if _, _, err := newMemoryWriter(&o); !errors.Is(err, ErrOption) {
			t.Errorf("%+v: expected %v, got: %v", o, ErrOption, err)
		}
	}
	w, _, err := newMemoryWriter(&WriterOptions{Format: RAR15, Solid: true})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, h := range []FileHeader{{Name: "a", SolidStart: true}, {Name: "a", Store: true}} {
		if _, err := w.CreateHeader(&h); !errors.Is(err, ErrOption) {
			t.Errorf("expected %v, got: %v", ErrOption, err)
		}
	}
	if _, err := NewWriter(new(bytes.Buffer), &WriterOptions{VolumeSizes: []int64{1000}}); !errors.Is(err, ErrOption) {
		t.Errorf("expected %v, got: %v", ErrOption, err)
	}
	for _, o := range []WriterOptions{
		{VolumeSize: int64(len(module)), SFX: module},
		{VolumeSize: 9000, VolumeName: func(int) string { return "\xff" }},
	} {
		w, _, err := newMemoryWriter(&o)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := errors.Join(addFiles(w, sampleFiles()), w.Close()); !errors.Is(err, ErrOption) {
			t.Errorf("expected %v, got: %v", ErrOption, err)
		}
	}
}

// FuzzChoices writes files with choices that depend on one another in volumes,
// and reads them again.
func FuzzChoices(f *testing.F) {
	f.Add(words(3000), uint16(0x1ff), uint16(900), uint16(2000), uint8(RAR50))
	f.Add(code(4000), uint16(0x2a3), uint16(1500), uint16(700), uint8(RAR29))
	f.Add(noise(6000), uint16(0x35c), uint16(1200), uint16(3000), uint8(RAR70))
	f.Fuzz(func(t *testing.T, data []byte, bits, first, rest uint16, format uint8) {
		on := func(i int) bool { return bits>>i&1 != 0 }
		o := &WriterOptions{Format: Format(format%4) + RAR20, Level: 1, Solid: on(0), SolidByVolume: on(1)}
		if on(2) {
			o.VolumeSizes = []int64{int64(first) + 1, int64(rest) + 1}
		}
		if on(3) {
			o.SFX = module[:100]
		}
		if o.Format >= RAR50 {
			o.QuickOpen, o.BLAKE2sp, o.NoCRC32 = on(4), on(5), on(5) && on(6)
			if on(4) && on(7) {
				o.QuickOpenAbove = 200
			}
			if on(8) {
				o.Recovery = 10
			}
			if on(9) {
				o.Comment = "a comment"
			}
		}
		if on(10) && o.Format >= RAR29 {
			o.Password, o.EncryptHeaders = "sesame", on(11)
		}
		w, m, err := newMemoryWriter(o)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		const count = 5
		piece := func(i int) []byte { return data[len(data)*i/count : len(data)*(i+1)/count] }
		for i := range count {
			out, err := w.CreateHeader(&FileHeader{Name: string(rune('a' + i)), Store: i == int(first%8), SolidStart: i == int(rest%8)})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if _, err := out.Write(piece(i)); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		if err := w.Close(); err != nil {
			if on(2) && errors.Is(err, ErrOption) {
				return // The volumes are too small.
			}
			t.Fatalf("expected no error, got: %v", err)
		}
		for i, b := range m.bytes() {
			if on(2) && int64(len(b)) > o.VolumeSizes[min(i, 1)] {
				t.Fatalf("volume %d: expected at most %d bytes, got: %d", i, o.VolumeSizes[min(i, 1)], len(b))
			}
		}
		r, err := open(m.bytes(), &ReaderOptions{Password: o.Password})
		if err != nil || len(r.Files) != count {
			t.Fatalf("expected %d files, got: %+v, %v", count, r, err)
		}
		for i, file := range r.Files {
			if got, err := readFile(file); err != nil || !bytes.Equal(got, piece(i)) {
				t.Fatalf("%s: expected its data, got: %d bytes, %v", file.Name, len(got), err)
			}
		}
	})
}
