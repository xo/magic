package rar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// sample is a file for the tests.
type sample struct {
	name string
	data []byte
	dir  bool
}

// noise gives n bytes that do not get smaller, always the same ones.
func noise(n int) []byte {
	b := make([]byte, n)
	r := rand.NewChaCha8([32]byte{1})
	_, _ = r.Read(b) // It never fails.
	return b
}

// words gives n bytes of text.
func words(n int) []byte {
	list := strings.Fields("the archive holds files of many kinds and each one is packed with a window that keeps what came before")
	r := rand.New(rand.NewPCG(1, 2))
	var b []byte
	for len(b) < n {
		b = append(b, list[r.IntN(len(list))]...)
		b = append(b, " \n"[r.IntN(8)/7])
	}
	return b[:n]
}

// code gives n bytes that look like a program for x86.
func code(n int) []byte {
	r := rand.New(rand.NewPCG(3, 4))
	var b []byte
	for len(b) < n {
		b = append(b, 0x55, 0x8b, 0xec, byte(r.IntN(8)), 0xe8)
		to := r.IntN(64)*512 - len(b)
		b = append(b, byte(to), byte(to>>8), byte(to>>16), byte(to>>24))
		b = append(b, words(r.IntN(6))...)
	}
	return b[:n]
}

// sampleFiles gives files of each kind that the packers treat in their own way.
func sampleFiles() []sample {
	wave := make([]byte, 20000)
	for i := range len(wave) / 2 {
		v := i * i / 50 % 4000
		wave[2*i], wave[2*i+1] = byte(v), byte(v>>8)
	}
	return []sample{
		{name: "words.txt", data: words(30000)},
		{name: "empty"},
		{name: "one", data: []byte("1")},
		{name: "dir", dir: true},
		{name: "dir/code.bin", data: code(25000)},
		{name: "noise", data: noise(9000)},
		{name: "wave", data: wave},
		{name: "again.txt", data: words(28000)},
	}
}

func formatName(f Format) string {
	return [...]string{"", "rar13", "rar15", "rar20", "rar29", "rar50", "rar70"}[f]
}

// memory keeps the volumes of a Writer.
type memory struct{ volumes []*volume }

type volume struct {
	bytes.Buffer
	closed bool
}

func (v *volume) Close() error {
	if v.closed {
		return errors.New("closing a volume twice")
	}
	v.closed = true
	return nil
}

func (m *memory) create(number int) (io.WriteCloser, error) {
	if number != len(m.volumes) {
		return nil, fmt.Errorf("creating volume %d after %d", number, len(m.volumes))
	}
	if number > 0 && !m.volumes[number-1].closed {
		return nil, errors.New("creating a volume before the last one is closed")
	}
	m.volumes = append(m.volumes, new(volume))
	return m.volumes[number], nil
}

func (m *memory) bytes() [][]byte {
	all := make([][]byte, 0, len(m.volumes))
	for _, v := range m.volumes {
		all = append(all, v.Bytes())
	}
	return all
}

// newMemoryWriter makes a Writer to memory, in volumes if the options say so.
func newMemoryWriter(o *WriterOptions) (*Writer, *memory, error) {
	m := &memory{}
	if o != nil && (o.VolumeSize != 0 || len(o.VolumeSizes) != 0) {
		w, err := NewVolumeWriter(m.create, o)
		return w, m, err
	}
	m.volumes = []*volume{{}}
	w, err := NewWriter(m.volumes[0], o)
	return w, m, err
}

var sampleTime = time.Date(2024, 6, 15, 12, 34, 56, 0, time.Local)

// addFiles adds files as entries of Unix. RAR 1.3 and 1.5 keep the mode of no
// directory.
func addFiles(w *Writer, files []sample) error {
	for _, f := range files {
		h := &FileHeader{Name: f.name, Dir: f.dir, Modified: sampleTime, HostOS: HostUnix, Attributes: 0o644}
		if f.dir {
			h.Attributes = 0o755
		}
		out, err := w.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := out.Write(f.data); err != nil {
			return err //nolint:wrapcheck // the test gives the error as it is
		}
	}
	return nil
}

// archive writes files, and gives the volumes.
func archive(t testing.TB, o *WriterOptions, files []sample) [][]byte {
	t.Helper()
	w, m, err := newMemoryWriter(o)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := errors.Join(addFiles(w, files), w.Close()); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return m.bytes()
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// TestWriterBytes checks the bytes of archives. rars 0.13.6 writes the same
// ones, with one thread, for the same files and random numbers.
func TestWriterBytes(t *testing.T) {
	t.Parallel()
	for _, test := range goldenArchives {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			sampled(t)
			got := digest(goldenArchive(t, test.options, test.one))
			if got != test.digest {
				t.Errorf("expected %q, got: %q", test.digest, got)
			}
		})
	}
}

// goldenArchive writes the sample files, or only the first one, with random
// numbers that are always the same. The time zone does not change the bytes.
func goldenArchive(t testing.TB, o WriterOptions, one bool) []byte {
	t.Helper()
	w, m, err := newMemoryWriter(&o)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	w.random = func(b []byte) {
		for i := range b {
			b[i] = 0x5a
		}
	}
	files := sampleFiles()
	if one {
		files = files[:1]
	}
	for _, f := range files {
		h := &FileHeader{Name: f.name, Dir: f.dir, Modified: goldenTime(o.Format), HostOS: HostUnix, Attributes: 0o644}
		if f.dir {
			h.Attributes = 0o755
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
	return bytes.Join(m.bytes(), nil)
}

// goldenTime gives a time that every zone writes as the same bytes. The formats
// before RAR 5 keep the local time.
func goldenTime(f Format) time.Time {
	if f == 0 || f >= RAR50 {
		return time.Date(2024, 6, 15, 12, 34, 56, 0, time.UTC)
	}
	return sampleTime
}

// TestRoundTrip reads what the Writer wrote, in every format.
func TestRoundTrip(t *testing.T) {
	t.Parallel()
	// Level 1 is the fastest one. It is enough where the packer does not matter.
	for format := RAR13; format <= RAR70; format++ {
		for _, test := range []struct {
			name    string
			options WriterOptions
			least   Format // The first format that has the options.
			volumes bool   // RAR 1.3 cannot hold these files in volumes.
		}{
			{name: "default"},
			{name: "level 1", options: WriterOptions{Level: 1}},
			{name: "level 5", options: WriterOptions{Level: 5}},
			{name: "stored", options: WriterOptions{Store: true}},
			{name: "solid", options: WriterOptions{Solid: true}},
			{name: "password", options: WriterOptions{Level: 1, Password: "sesame"}},
			{name: "solid password", options: WriterOptions{Password: "sesame", Solid: true}},
			{name: "comment", options: WriterOptions{Level: 1, Comment: "a comment"}},
			{name: "lock", options: WriterOptions{Level: 1, Lock: true}},
			{name: "headers", options: WriterOptions{Level: 1, Password: "sesame", EncryptHeaders: true}, least: RAR29},
			{name: "headers comment", options: WriterOptions{Level: 1, Password: "sesame", EncryptHeaders: true, Comment: "secret"}, least: RAR29},
			{name: "recovery", options: WriterOptions{Level: 1, Recovery: 5}, least: RAR20},
			{name: "everything", options: WriterOptions{Password: "sesame", EncryptHeaders: true, Comment: "c", Recovery: 3, Lock: true, Solid: true}, least: RAR29},
			{name: "quick open", options: WriterOptions{Level: 1, QuickOpen: true, BLAKE2sp: true, Name: "first.rar"}, least: RAR50},
			{name: "volumes", options: WriterOptions{Level: 1, VolumeSize: 5000}, volumes: true},
			{name: "solid volumes", options: WriterOptions{VolumeSize: 5000, Solid: true}, volumes: true},
			{name: "stored volumes", options: WriterOptions{VolumeSize: 700, Store: true}, volumes: true},
			{name: "password volumes", options: WriterOptions{Level: 1, VolumeSize: 5000, Password: "sesame", Lock: true}, volumes: true},
			{name: "headers volumes", options: WriterOptions{Level: 1, VolumeSize: 5000, Password: "sesame", EncryptHeaders: true}, least: RAR29, volumes: true},
			{name: "recovery volumes", options: WriterOptions{Level: 1, VolumeSize: 5000, Recovery: 200, Lock: true}, least: RAR50, volumes: true},
		} {
			if format < test.least || test.volumes && format == RAR13 {
				continue
			}
			t.Run(formatName(format)+"/"+test.name, func(t *testing.T) {
				t.Parallel()
				sampled(t)
				o := test.options
				o.Format = format
				checkArchive(t, archive(t, &o, sampleFiles()), &o, sampleFiles())
			})
		}
	}
	t.Run("rar13/volumes", func(t *testing.T) {
		t.Parallel()
		o := &WriterOptions{Format: RAR13, VolumeSize: 2000, Lock: true}
		checkArchive(t, archive(t, o, sampleFiles()[:1]), o, sampleFiles()[:1])
	})
}

// checkArchive reads an archive, and compares it with the files that went in.
func checkArchive(t *testing.T, volumes [][]byte, o *WriterOptions, files []sample) {
	t.Helper()
	for i, b := range volumes {
		if o.VolumeSize != 0 && int64(len(b)) > o.VolumeSize {
			t.Errorf("volume %d: expected at most %d bytes, got: %d", i, o.VolumeSize, len(b))
		}
		// Each volume has the lock.
		one, err := open([][]byte{b}, &ReaderOptions{Password: o.Password})
		if err != nil {
			t.Fatalf("volume %d: expected no error, got: %v", i, err)
		}
		if one.Locked != o.Lock || one.Volume != (o.VolumeSize != 0) {
			t.Errorf("volume %d: expected lock %v, got: %v, volume %v", i, o.Lock, one.Locked, one.Volume)
		}
	}
	r, err := open(volumes, &ReaderOptions{Password: o.Password})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	format := min(o.Format, RAR50)
	if r.Format != format || r.Solid != o.Solid || r.Encrypted != o.EncryptHeaders || r.More || r.Truncated {
		t.Errorf("expected format %d, solid %v and encrypted %v, got: %+v", format, o.Solid, o.EncryptHeaders, r)
	}
	if (r.RecoveryOffset != 0) != (o.Recovery != 0) {
		t.Errorf("expected recovery of %d percent, got: offset %d", o.Recovery, r.RecoveryOffset)
	}
	if comment, err := r.ReadComment(); err != nil || comment != o.Comment {
		t.Errorf("expected comment %q, got: %q, %v", o.Comment, comment, err)
	}
	if len(r.Files) != len(files) {
		t.Fatalf("expected %d files, got: %d", len(files), len(r.Files))
	}
	for i, f := range r.Files {
		want := files[i]
		if f.Name != want.name || f.Dir != want.dir || !f.Modified.Equal(sampleTime) {
			t.Errorf("expected %q of %v, got: %q of %v, dir %v", want.name, sampleTime, f.Name, f.Modified, f.Dir)
		}
		if format >= RAR20 {
			mode := fs.FileMode(0o644)
			if want.dir {
				mode = fs.ModeDir | 0o755
			}
			if f.Mode() != mode {
				t.Errorf("%s: expected mode %v, got: %v", f.Name, mode, f.Mode())
			}
		}
		if f.Dir {
			continue
		}
		if f.UnpackedSize != int64(len(want.data)) || f.Encrypted != (o.Password != "") {
			t.Errorf("%s: expected %d bytes, got: %d, encrypted %v", f.Name, len(want.data), f.UnpackedSize, f.Encrypted)
		}
		if data, err := readFile(f); err != nil || !bytes.Equal(data, want.data) {
			t.Errorf("%s: expected its %d bytes, got: %d bytes, %v", f.Name, len(want.data), len(data), err)
		}
	}
}

func TestWriterMetadata(t *testing.T) {
	t.Parallel()
	exact := time.Date(2023, 1, 2, 3, 4, 5, 123456700, time.UTC)
	for _, test := range []struct {
		name   string
		header FileHeader
		check  func(f *File) bool
	}{
		{"times", FileHeader{Name: "a", Modified: exact, Created: exact.Add(time.Hour), Accessed: exact.Add(-time.Hour)}, func(f *File) bool {
			return f.Modified.Equal(exact) && f.Created.Equal(exact.Add(time.Hour)) && f.Accessed.Equal(exact.Add(-time.Hour))
		}},
		{"attributes of Windows", FileHeader{Name: "a", HostOS: HostWindows, Attributes: 0x23}, func(f *File) bool {
			return f.HostOS == HostWindows && f.Attributes == 0x23
		}},
		{"a comment", FileHeader{Name: "a", Comment: "about a"}, func(f *File) bool {
			comment, err := f.ReadComment()
			return err == nil && comment == "about a"
		}},
		{"a name with a slash at its end", FileHeader{Name: "a/"}, func(f *File) bool { return f.Name == "a" && f.Dir }},
		{"a name that is not UTF-8", FileHeader{Name: "a\xe9", HostOS: HostUnix}, func(f *File) bool { return f.Name == "a\xe9" && f.RawName != "" }},
		{"a symbolic link", FileHeader{Name: "a", Link: LinkSymlink, Linkname: "../b"}, func(f *File) bool {
			return f.Link == LinkSymlink && f.Linkname == "../b" && f.Mode()&fs.ModeSymlink != 0
		}},
		{"a symbolic link of Windows", FileHeader{Name: "a", Link: LinkWinSymlink, Linkname: "b"}, func(f *File) bool {
			return f.Link == LinkWinSymlink && f.Linkname == "b"
		}},
		{"a junction", FileHeader{Name: "a", Link: LinkJunction, Linkname: "b"}, func(f *File) bool { return f.Link == LinkJunction }},
		{"a hard link", FileHeader{Name: "a", Link: LinkHard, Linkname: "first"}, func(f *File) bool {
			return f.Link == LinkHard && f.Linkname == "first"
		}},
		{"a copy", FileHeader{Name: "a", Link: LinkCopy, Linkname: "first"}, func(f *File) bool {
			return f.Link == LinkCopy && f.Linkname == "first"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			w, m, err := newMemoryWriter(nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if err := addFiles(w, []sample{{name: "first", data: []byte("first")}}); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if _, err := w.CreateHeader(&test.header); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			r, err := open(m.bytes(), nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if len(r.Files) != 2 || !test.check(r.Files[1]) {
				t.Errorf("expected the header %+v, got: %+v", test.header, r.Files[len(r.Files)-1].FileHeader)
			}
		})
	}
}

// TestLegacyLink checks that RAR 2.0 to 4.x keep the target of a link as the
// data of the file.
func TestLegacyLink(t *testing.T) {
	t.Parallel()
	for _, o := range []WriterOptions{{Format: RAR20}, {Format: RAR29}, {Format: RAR29, Solid: true, Password: "p"}} {
		w, m, err := newMemoryWriter(&o)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		_, err = w.CreateHeader(&FileHeader{Name: "a", Link: LinkSymlink, Linkname: "../target"})
		err = errors.Join(err, addFiles(w, sampleFiles()[:1]), w.Close())
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		r, err := open(m.bytes(), &ReaderOptions{Password: "p"})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if data, err := readFile(r.Files[0]); err != nil || r.Files[0].Link != LinkSymlink || string(data) != "../target" {
			t.Errorf("expected a link to %q, got: %q, kind %d, %v", "../target", data, r.Files[0].Link, err)
		}
		if data, err := readFile(r.Files[1]); err != nil || !bytes.Equal(data, sampleFiles()[0].data) {
			t.Errorf("expected the data of the next file, got: %d bytes, %v", len(data), err)
		}
	}
}

func TestWriterOptionErrors(t *testing.T) {
	t.Parallel()
	for _, o := range []WriterOptions{
		{Format: RAR70 + 1},
		{Level: 6},
		{Level: -1},
		{Solid: true, Store: true},
		{EncryptHeaders: true},
		{EncryptHeaders: true, Password: "p", Format: RAR20},
		{Recovery: -1},
		{Recovery: 1001},
		{Recovery: 101, Format: RAR29},
		{Recovery: 1, Format: RAR15},
		{Recovery: 1, Format: RAR29, VolumeSize: 9999},
		{Name: "a", Format: RAR29},
		{Name: "a\xff"},
		{Name: "a", VolumeSize: 9999},
		{BLAKE2sp: true, Format: RAR29},
		{QuickOpen: true, Format: RAR29},
		{Dictionary: 1000},
		{Dictionary: 1000, Format: RAR29},
		{Dictionary: 8 << 20, Format: RAR29},
		{Comment: "a", Format: RAR20, VolumeSize: 9999},
		{Comment: strings.Repeat("a", 1<<16), Format: RAR29},
		{Password: "p", Format: RAR13, VolumeSize: 9999},
		{VolumeSize: -1},
	} {
		if _, _, err := newMemoryWriter(&o); !errors.Is(err, ErrOption) {
			t.Errorf("%+v: expected %v, got: %v", o, ErrOption, err)
		}
	}
	if _, err := NewWriter(io.Discard, &WriterOptions{VolumeSize: 1}); !errors.Is(err, ErrOption) {
		t.Errorf("expected %v, got: %v", ErrOption, err)
	}
}

func TestHeaderErrors(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		options WriterOptions
		header  FileHeader
	}{
		{header: FileHeader{}},
		{header: FileHeader{Name: "/a"}},
		{header: FileHeader{Name: "../a"}},
		{header: FileHeader{Name: `a\..\b`}},
		{header: FileHeader{Name: "a\x00"}},
		{header: FileHeader{Name: "a", Link: LinkHard, Linkname: "b"}},
		{header: FileHeader{Name: "a", Link: LinkSymlink}},
		{header: FileHeader{Name: "a", Link: LinkCopy + 1, Linkname: "b"}},
		{WriterOptions{VolumeSize: 9999}, FileHeader{Name: "a", Comment: "c"}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: `\a`}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: "c:a"}},
		{WriterOptions{Format: RAR20}, FileHeader{Name: "a", Created: sampleTime}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: "a", Modified: time.Date(1979, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: "a", Link: LinkHard, Linkname: "b"}},
		{WriterOptions{Format: RAR29, Password: "p", EncryptHeaders: true}, FileHeader{Name: "a", Comment: "c"}},
		{WriterOptions{Format: RAR15}, FileHeader{Name: "a", Link: LinkSymlink, Linkname: "b"}},
		{WriterOptions{Format: RAR13}, FileHeader{Name: strings.Repeat("a", 256)}},
		{WriterOptions{Format: RAR13, VolumeSize: 9999}, FileHeader{Name: "a", Dir: true}},
	} {
		w, _, err := newMemoryWriter(&test.options)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := w.CreateHeader(&test.header); !errors.Is(err, ErrOption) {
			t.Errorf("%+v: expected %v, got: %v", test.header, ErrOption, err)
		}
		if err := w.Close(); err != nil && !errors.Is(err, ErrOption) {
			t.Errorf("expected no error, got: %v", err)
		}
	}
}

func TestWriterClosed(t *testing.T) {
	t.Parallel()
	w, _, err := newMemoryWriter(nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	a, err := w.Create("a")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	dir, err := w.Create("dir/")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err := a.Write([]byte("late")); err == nil {
		t.Error("expected an error of a write after the next file, got: nil")
	}
	if _, err := dir.Write([]byte("data")); !errors.Is(err, ErrOption) {
		t.Errorf("expected %v, got: %v", ErrOption, err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
	if err := w.Close(); err == nil {
		t.Error("expected an error of the second Close, got: nil")
	}
	if _, err := w.Create("b"); err == nil {
		t.Error("expected an error of Create after Close, got: nil")
	}
}

func TestSmallVolumes(t *testing.T) {
	t.Parallel()
	for format := RAR13; format <= RAR70; format++ {
		w, m, err := newMemoryWriter(&WriterOptions{Format: format, VolumeSize: 60})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := addFiles(w, sampleFiles()[:1]); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := w.Close(); !errors.Is(err, ErrOption) {
			t.Errorf("%s: expected %v, got: %v", formatName(format), ErrOption, err)
		}
		for i, v := range m.volumes {
			if !v.closed {
				t.Errorf("%s: expected volume %d closed, got: open", formatName(format), i)
			}
		}
	}
}

// countedFile is a temporary file that counts the calls of Close.
type countedFile struct {
	*os.File
	closed *int
}

func (f countedFile) Close() error {
	*f.closed++
	return f.File.Close() //nolint:wrapcheck // the test gives the error as it is
}

func TestTempFiles(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR13, RAR15, RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			o := WriterOptions{Format: format, Level: 1, Password: "p"}
			if format >= RAR29 {
				o.Recovery = 10
			}
			random := func(b []byte) { clear(b) }
			write := func(o WriterOptions) []byte {
				w, m, err := newMemoryWriter(&o)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				w.random = random
				if err := errors.Join(addFiles(w, sampleFiles()), w.Close()); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				return m.volumes[0].Bytes()
			}
			want := write(o)

			// The files of the caller are closed once, and stay.
			dir := t.TempDir()
			var closed []*int
			o.MaxMemory = -1
			o.TempFile = func() (TempFile, error) {
				f, err := os.CreateTemp(dir, "")
				closed = append(closed, new(int))
				return countedFile{f, closed[len(closed)-1]}, err //nolint:wrapcheck // the test gives the error as it is
			}
			if !bytes.Equal(write(o), want) {
				t.Error("expected the same archive with the files of the caller, got another one")
			}
			if len(closed) == 0 {
				t.Error("expected temporary files, got: none")
			}
			for i, n := range closed {
				if *n != 1 {
					t.Errorf("file %d: expected 1 call of Close, got: %d", i, *n)
				}
			}
			if left, err := os.ReadDir(dir); err != nil || len(left) != len(closed) {
				t.Errorf("expected %d files to stay, got: %d, %v", len(closed), len(left), err)
			}

			// The files of the Writer go away.
			o.TempFile, o.TempDir = nil, t.TempDir()
			if !bytes.Equal(write(o), want) {
				t.Error("expected the same archive with files of the Writer, got another one")
			}
			if left, err := os.ReadDir(o.TempDir); err != nil || len(left) != 0 {
				t.Errorf("expected no files, got: %d, %v", len(left), err)
			}
		})
	}
}

func TestTempFileError(t *testing.T) {
	t.Parallel()
	fail := errors.New("no more files")
	w, _, err := newMemoryWriter(&WriterOptions{MaxMemory: -1, TempFile: func() (TempFile, error) { return nil, fail }})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := errors.Join(addFiles(w, sampleFiles()), w.Close()); !errors.Is(err, fail) {
		t.Errorf("expected %v, got: %v", fail, err)
	}
}

// TestSalts checks that no two archives, and no two files of RAR 5, are
// encrypted in the same way.
func TestSalts(t *testing.T) {
	t.Parallel()
	files := []sample{{name: "a", data: words(5000)}, {name: "b", data: words(5000)}}
	for _, format := range []Format{RAR29, RAR50} {
		o := &WriterOptions{Format: format, Password: "p", Store: true}
		a, b := archive(t, o, files)[0], archive(t, o, files)[0]
		if bytes.Contains(b, a[len(a)/2:len(a)/2+64]) {
			t.Errorf("%s: expected other data in the second archive, got the same", formatName(format))
		}
		if format == RAR50 && bytes.Contains(a[5100:], a[300:364]) {
			t.Errorf("%s: expected other data in the second file, got the same", formatName(format))
		}
	}
}

// TestLargeRecovery checks the size of large recovery records (D75). The shape of
// the record makes it up to twice as large as the percentage of a small archive.
func TestLargeRecovery(t *testing.T) {
	t.Parallel()
	files := []sample{{name: "noise", data: noise(100000)}}
	plain := len(archive(t, nil, files)[0])
	for _, percent := range []int{100, 101, 250, 1000} {
		b := archive(t, &WriterOptions{Recovery: percent}, files)
		record := len(b[0]) - plain
		if want := plain * percent / 100; record < want || record > 2*want {
			t.Errorf("%d percent: expected %d to %d bytes, got: %d", percent, want, 2*want, record)
		}
		if got, err := open(b, nil); err != nil || len(got.Files) != 1 {
			t.Errorf("expected one file, got: %+v, %v", got, err)
		}
	}
}

func TestFileInfoHeader(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"dir/a":    {Data: []byte("data"), Mode: 0o640 | fs.ModeSetuid, ModTime: sampleTime},
		"dir/link": {Data: []byte("a"), Mode: 0o777 | fs.ModeSymlink},
		"dir/pipe": {Mode: 0o600 | fs.ModeNamedPipe},
	}
	for _, test := range []struct {
		name string
		attr uint64
		link LinkKind
		dir  bool
	}{{"dir/a", 0o104640, LinkNone, false}, {"dir/link", 0o120777, LinkSymlink, false}, {"dir", 0o040555, LinkNone, true}} {
		fi, err := files.Lstat(test.name)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		h, err := FileInfoHeader(fi, "a")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if h.Name != fi.Name() || h.Attributes != test.attr || h.Link != test.link || h.Dir != test.dir || h.Mode() != fi.Mode() {
			t.Errorf("%s: expected attributes %o, got: %+v", test.name, test.attr, h)
		}
	}
	fi, err := files.Lstat("dir/pipe")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err := FileInfoHeader(fi, ""); !errors.Is(err, ErrOption) {
		t.Errorf("expected %v, got: %v", ErrOption, err)
	}
}

// TestRARLAB compares the Writer with rar of RARLAB: the size of the recovery
// record, the repair with it, and the lock of each volume (D75). It skips
// without rar.
func TestRARLAB(t *testing.T) {
	t.Parallel()
	needRAR(t)
	data := noise(100000)
	files := []sample{{name: "noise", data: data}}
	for _, percent := range []int{1, 10, 100, 101, 250, 1000} {
		t.Run(fmt.Sprintf("recovery %d", percent), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "noise", data)
			runRAR(t, dir, "a", "-m0", "-ts-", fmt.Sprintf("-rr%d", percent), "own.rar", "noise")
			b := archive(t, &WriterOptions{Store: true, Recovery: percent}, files)[0]
			if want, got := recordSize(t, loadFile(t, dir, "own.rar")), recordSize(t, b); got < want-8 || got > want+8 {
				// The headers differ: rars writes a checksum of the record.
				t.Errorf("expected a record of about %d bytes, got: %d", want, got)
			}

			// A small record can repair only some of the damage.
			for i := range 50 * min(percent, 100) {
				b[5000+i] ^= 0x55
			}
			writeFile(t, dir, "go.rar", b)
			runRAR(t, dir, "r", "-y", "go.rar")
			runRAR(t, dir, "x", "-y", "fixed.go.rar", "out/")
			if !bytes.Equal(loadFile(t, dir, "out/noise"), data) {
				t.Error("expected the file after the repair, got another one")
			}
		})
	}
	t.Run("lock", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeFile(t, dir, "noise", data)
		runRAR(t, dir, "a", "-m0", "-k", "-v30000b", "own.rar", "noise")
		set := archive(t, &WriterOptions{Store: true, Lock: true, VolumeSize: 30000}, files)
		for i, b := range set {
			writeFile(t, dir, fmt.Sprintf("go.part%d.rar", i+1), b)
		}
		for i := range set {
			for _, name := range []string{"own", "go"} {
				name = fmt.Sprintf("%s.part%d.rar", name, i+1)
				if r, err := open([][]byte{loadFile(t, dir, name)}, nil); err != nil || !r.Locked {
					t.Errorf("%s: expected a lock, got: none, %v", name, err)
				}
				if out := runRAR(t, dir, "l", name); !strings.Contains(out, "lock") {
					t.Errorf("%s: expected that rar shows a lock, got: %s", name, out)
				}
			}
		}
		runRAR(t, dir, "x", "-y", "go.part1.rar", "out/")
		if !bytes.Equal(loadFile(t, dir, "out/noise"), data) {
			t.Error("expected the file of the volumes, got another one")
		}
	})
}

// recordSize gives the size of the recovery record of an archive.
func recordSize(t *testing.T, b []byte) int64 {
	t.Helper()
	r, err := open([][]byte{b}, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if r.RecoveryOffset == 0 {
		t.Fatal("expected a recovery record, got: none")
	}
	return int64(len(b)) - r.RecoveryOffset
}

// TestVolumeSizesWithRecovery writes a stored file in volumes of many sizes
// with a recovery record, whose size grows in steps. No volume can be over its
// size, and rar must accept some of them.
func TestVolumeSizesWithRecovery(t *testing.T) {
	t.Parallel()
	data := make([]byte, 45000)
	r := rand.New(rand.NewPCG(0x766f6c, 0x7272))
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	for _, percent := range []int{1, 5, 10} {
		t.Run(fmt.Sprintf("recovery %d", percent), func(t *testing.T) {
			t.Parallel()
			for size := int64(3000); size <= 60000; size += 500 {
				o := &WriterOptions{Format: RAR50, Store: true, VolumeSize: size, Recovery: percent}
				w, m, err := newMemoryWriter(o)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				out, err := w.Create("a.bin")
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if _, err := out.Write(data); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if err := w.Close(); err != nil {
					t.Errorf("volumes of %d bytes: expected no error, got: %v", size, err)
					continue
				}
				for i, b := range m.bytes() {
					if int64(len(b)) > size {
						t.Errorf("volumes of %d bytes: expected no volume over the size, got: %d has %d", size, i, len(b))
					}
				}
				f, err := openArchive(t, m.bytes(), "").Files[0].Open()
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, data) {
					t.Errorf("volumes of %d bytes: expected the data of the file, got: %d bytes, %v", size, len(got), err)
				}
				if _, err := exec.LookPath("rar"); err == nil && runtime.Compiler != "tinygo" && size%5000 == 0 {
					dir := t.TempDir()
					for i, b := range m.bytes() {
						writeFile(t, dir, fmt.Sprintf("a.part%02d.rar", i+1), b)
					}
					runRAR(t, dir, "t", "a.part01.rar")
				}
			}
		})
	}
}

// needRAR skips a test that runs rar, if it is not installed. TinyGo cannot
// start a program in another folder.
func needRAR(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("rar"); err != nil || runtime.Compiler == "tinygo" {
		t.Skip("rar is not installed, or the test cannot run it")
	}
}

func runRAR(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("rar", args...) //nolint:gosec // the test gives the arguments
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rar %v: expected no error, got: %v\n%s", args, err, out)
	}
	return string(out)
}

func loadFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return b
}

func writeFile(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
}

// FuzzWriter packs any data, and reads it again.
func FuzzWriter(f *testing.F) {
	f.Add(words(2000), uint8(RAR29), uint8(3), uint16(500), false)
	f.Add(code(3000), uint8(RAR50), uint8(5), uint16(0), true)
	f.Add(noise(1500), uint8(RAR13), uint8(1), uint16(0), true)
	f.Add(code(9000), uint8(RAR29), uint8(193), uint16(700), false)
	f.Fuzz(func(t *testing.T, data []byte, format, level uint8, size uint16, solid bool) {
		o := &WriterOptions{Format: Format(format%6) + RAR13, Level: int(level % 6), VolumeSize: int64(size), Solid: solid, Goroutines: int(level / 64)}
		files := []sample{{name: "a", data: data[:len(data)/2]}, {name: "b", data: data[len(data)/2:]}}
		if o.Format == RAR13 {
			// Level 5 of RAR 1.3 and 1.5 can break a solid archive, as in rars.
			o.VolumeSize = 0
		}
		if o.Format <= RAR15 && solid {
			o.Level = min(max(o.Level, 1), 4)
		}
		w, m, err := newMemoryWriter(o)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := errors.Join(addFiles(w, files), w.Close()); err != nil {
			if o.VolumeSize != 0 && errors.Is(err, ErrOption) {
				return // The volumes are too small.
			}
			t.Fatalf("expected no error, got: %v", err)
		}
		r, err := open(m.bytes(), nil)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for i, file := range r.Files {
			if got, err := readFile(file); err != nil || !bytes.Equal(got, files[i].data) {
				t.Fatalf("%s: expected its data, got: %d bytes, %v", file.Name, len(got), err)
			}
		}
	})
}
