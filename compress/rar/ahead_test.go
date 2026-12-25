package rar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"

	"github.com/xo/magic/compress/rar/internal/pack"
)

// TestGoroutinesGolden writes the archives of TestWriterBytes with goroutines.
func TestGoroutinesGolden(t *testing.T) {
	t.Parallel()
	for _, test := range goldenArchives {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			sampled(t)
			test.options.Goroutines = 3
			if got := digest(goldenArchive(t, test.options, test.one)); got != test.digest {
				t.Errorf("expected %q, got: %q", test.digest, got)
			}
		})
	}
}

// countingRandom fills bytes with numbers that differ in each call, so that the
// order of the calls shows in the archive.
func countingRandom() func(b []byte) {
	n := byte(0)
	return func(b []byte) {
		n++
		for i := range b {
			b[i] = n + byte(i)*7
		}
	}
}

// TestGoroutines compares archives that several goroutines pack with those of
// one.
func TestGoroutines(t *testing.T) {
	t.Parallel()
	files := make([]sample, 0, 16)
	for i := range 2 {
		for _, f := range sampleFiles() {
			f.name = fmt.Sprintf("%d %s", i, f.name)
			f.data = f.data[len(f.data)*i/4:]
			files = append(files, f)
		}
	}
	for format := RAR13; format <= RAR70; format++ {
		for i, o := range []WriterOptions{
			{}, {Level: 1}, {Level: 5}, {Solid: true}, {Store: true},
			{Password: "sesame"}, {Password: "sesame", VolumeSize: 20000}, {VolumeSize: 7000},
			{Password: "sesame", MaxMemory: -1}, {MaxMemory: 200000}, {VolumeSize: 9000, MaxMemory: -1, Solid: true},
			{Password: "sesame", BLAKE2sp: true, QuickOpen: true, Recovery: 5, EncryptHeaders: true},
			{Filter: Filter{Kind: FilterE8}}, {Coding: CodingPPMd}, {Coding: CodingPPMd, Solid: true, Level: 5},
		} {
			switch {
			case format < RAR50 && o.BLAKE2sp, format != RAR29 && o.Coding != CodingAuto,
				format < RAR29 && o.Filter.Kind != FilterAuto, format == RAR13 && o.VolumeSize != 0,
				format <= RAR15 && o.Solid && o.VolumeSize != 0:
				continue
			case format <= RAR15 && o.Solid:
				o.Level = 2
			}
			t.Run(fmt.Sprintf("%s %d", formatName(format), i), func(t *testing.T) {
				t.Parallel()
				sampled(t)
				o := o
				o.Format = format
				write := func(goroutines int) []byte {
					o := o
					o.Goroutines = goroutines
					if o.MaxMemory != 0 {
						o.TempDir = t.TempDir()
					}
					w, m, err := newMemoryWriter(&o)
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					w.random = countingRandom()
					if err := errors.Join(addFiles(w, files), w.Close()); err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					if w.store.free != max(newStorage(&o).free, 0) {
						t.Errorf("expected all memory back, got: %d bytes", w.store.free)
					}
					if o.TempDir != "" {
						if left, err := os.ReadDir(o.TempDir); err != nil || len(left) != 0 {
							t.Errorf("expected no temporary files at the end, got: %d, %v", len(left), err)
						}
					}
					return bytes.Join(m.bytes(), nil)
				}
				want := write(1)
				if got := write(4); !bytes.Equal(got, want) {
					t.Error("expected the archive of one goroutine, got: another one")
				}
			})
		}
	}
}

// failingWriter fails after some bytes.
type failingWriter struct {
	left int
	err  error
}

func (w *failingWriter) Write(b []byte) (int, error) {
	if w.left -= len(b); w.left < 0 {
		return 0, w.err
	}
	return len(b), nil
}

// failingFile is a TempFile that cannot be read from an offset on.
type failingFile struct {
	TempFile
	from int64
	err  error
}

func (f failingFile) ReadAt(b []byte, off int64) (int, error) {
	if off+int64(len(b)) > f.from {
		return 0, f.err
	}
	return f.TempFile.ReadAt(b, off) //nolint:wrapcheck // the test gives the error as it is
}

// TestGoroutinesErrors stops an archive in the middle. Close gives the error, and
// leaves no goroutine and no open file behind.
func TestGoroutinesErrors(t *testing.T) {
	t.Parallel()
	fail := errors.New("a fault")
	for _, format := range []Format{RAR15, RAR29, RAR50} {
		for _, kind := range []string{"output", "volume", "source", "file"} {
			for _, solid := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s %s %v", formatName(format), kind, solid), func(t *testing.T) {
					t.Parallel()
					var closed []*int
					o := WriterOptions{Format: format, Level: 1, Solid: solid, Goroutines: 4, MaxMemory: -1}
					dir := t.TempDir()
					o.TempFile = func() (TempFile, error) {
						if kind == "file" && len(closed) == 1 {
							return nil, fail
						}
						f, err := os.CreateTemp(dir, "")
						closed = append(closed, new(int))
						c := countedFile{f, closed[len(closed)-1]}
						if kind == "source" && len(closed) == 1 {
							return failingFile{c, 60000, fail}, err //nolint:wrapcheck // the test gives the error as it is
						}
						return c, err //nolint:wrapcheck // the test gives the error as it is
					}
					var w *Writer
					var err error
					if kind == "volume" {
						o.VolumeSize = 5000
						w, err = NewVolumeWriter(func(n int) (io.WriteCloser, error) {
							if n == 2 {
								return nil, fail
							}
							return new(volume), nil
						}, &o)
					} else {
						left := 1 << 30
						if kind == "output" {
							left = 15000
						}
						w, err = NewWriter(&failingWriter{left: left, err: fail}, &o)
					}
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					err = errors.Join(addFiles(w, append(sampleFiles(), sampleFiles()[4:]...)), w.Close())
					if !errors.Is(err, fail) {
						t.Errorf("expected %v, got: %v", fail, err)
					}
					for i, n := range closed {
						if *n != 1 {
							t.Errorf("file %d: expected 1 call of Close, got: %d", i, *n)
						}
					}
				})
			}
		}
	}
}

// played is a pack.Output that stops a file at a question.
type played struct {
	log  []string
	stop int
}

func (p *played) Write(i int, b []byte) error {
	p.log = append(p.log, fmt.Sprintf("write %d %s", i, b))
	return nil
}

func (p *played) Close(i int, r pack.Result) error {
	p.log = append(p.log, fmt.Sprintf("close %d %v %d", i, r.Store, r.Packed))
	return nil
}

func (p *played) GoesOn(i int, packed, block, coded int64) bool {
	p.log = append(p.log, fmt.Sprintf("ask %d %d %d %d", i, packed, block, coded))
	p.stop--
	return p.stop != 0
}

// TestTapeJudge plays a large file, whose volumes can ask to store it.
func TestTapeJudge(t *testing.T) {
	t.Parallel()
	for stop, want := range [][]string{
		{"ask 7 0 3 10", "write 7 abc", "ask 7 3 2 20", "write 7 de", "close 7 false 5"},
		{"ask 7 0 3 10", "close 7 true 0"},
		{"ask 7 0 3 10", "write 7 abc", "ask 7 3 2 20", "close 7 true 0"},
	} {
		w, _, err := newMemoryWriter(&WriterOptions{Format: RAR29})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		rec := &tape15{tape: &tape{data: &spool{s: w.store}, stopped: func() bool { return false }}, judged: true}
		at := int64(0)
		for i, b := range []string{"abc", "de"} {
			if !rec.GoesOn(0, at, int64(len(b)), int64(10*i+10)) {
				t.Error("expected a file that goes on, got: one that stops")
			}
			if err := rec.Write(0, []byte(b)); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			at += int64(len(b))
		}
		if err := rec.Close(0, pack.Result{Packed: at, Method: 0x33}); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		p := &played{stop: stop}
		o := &output15{Output: p, w: w, members: []int{7}, next: func(int) error { return nil }}
		if err := errors.Join(rec.play15(0, o), rec.data.Close(), w.Close()); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if !slices.Equal(p.log, want) {
			t.Errorf("expected %q, got: %q", want, p.log)
		}
	}
}
