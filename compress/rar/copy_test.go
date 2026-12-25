package rar

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// openArchive reads volumes, with a password or an empty string.
func openArchive(t testing.TB, volumes [][]byte, password string) *Reader {
	t.Helper()
	r, err := open(volumes, &ReaderOptions{Password: password})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return r
}

// change is what a test does with the header of a file. It gives false to leave
// the file out.
type change func(h *FileHeader) bool

// rewrite copies an archive to a new one, and adds files.
func rewrite(r *Reader, o *WriterOptions, edit change, add []sample) ([][]byte, error) {
	w, m, err := newMemoryWriter(o)
	if err != nil {
		return nil, err
	}
	for _, f := range r.Files {
		h := f.FileHeader
		if edit != nil && !edit(&h) {
			continue
		}
		if err := w.CopyHeader(&h, f); err != nil {
			return nil, errors.Join(err, w.Close())
		}
	}
	if err := errors.Join(addFiles(w, add), w.Close()); err != nil {
		return nil, err
	}
	return m.bytes(), nil
}

// optionsOf gives the options to write an archive like r.
func optionsOf(t testing.TB, r *Reader) *WriterOptions {
	t.Helper()
	o, err := r.WriterOptions()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return o
}

// without leaves out the file of a name.
func without(name string) change {
	return func(h *FileHeader) bool { return h.Name != name }
}

// checkContents compares the names and the data of the files of r.
func checkContents(t testing.TB, r *Reader, files []sample) {
	t.Helper()
	if len(r.Files) != len(files) {
		t.Fatalf("expected %d files, got: %d", len(files), len(r.Files))
	}
	for i, f := range r.Files {
		if f.Name != files[i].name || f.Dir != files[i].dir {
			t.Errorf("expected %q, got: %q", files[i].name, f.Name)
		}
		got, err := readFile(f)
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", f.Name, err)
		}
		if !bytes.Equal(got, files[i].data) {
			t.Errorf("%s: expected its data, got: %d other bytes", f.Name, len(got))
		}
	}
}

// packedBytes gives the packed data of a file.
func packedBytes(t testing.TB, f *File) []byte {
	t.Helper()
	b, err := io.ReadAll(io.NewSectionReader(f.packedData(), 0, parted(f.parts).size()))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return b
}

// kept counts the files of b that have the packed data of the file of a with the
// same name.
func kept(t testing.TB, a, b *Reader) int {
	t.Helper()
	n := 0
	for _, f := range b.Files {
		i := slices.IndexFunc(a.Files, func(g *File) bool { return g.Name == f.Name })
		if i >= 0 && !f.Dir && f.UnpackedSize > 0 && bytes.Equal(packedBytes(t, a.Files[i]), packedBytes(t, f)) {
			n++
		}
	}
	return n
}

// TestCopy deletes, adds and renames files in archives of every format, and
// reads the results.
func TestCopy(t *testing.T) {
	t.Parallel()
	files := sampleFiles()
	extra := sample{name: "new.txt", data: words(20000)[9000:]}
	for format := RAR13; format <= RAR70; format++ {
		for _, test := range []struct {
			name string
			o    WriterOptions
		}{
			{"plain", WriterOptions{Level: 1}},
			{"solid", WriterOptions{Level: 1, Solid: true}},
			{"store", WriterOptions{Store: true}},
			{"password", WriterOptions{Level: 1, Password: "sesame", Comment: "a comment"}},
			{"solid password", WriterOptions{Level: 1, Password: "sesame", Solid: true}},
			{"headers", WriterOptions{Level: 1, Password: "sesame", EncryptHeaders: true}},
			{"record", WriterOptions{Level: 1, Recovery: 5}},
		} {
			o := test.o
			o.Format = format
			if o.EncryptHeaders && format < RAR29 || o.Recovery != 0 && format < RAR20 {
				continue
			}
			t.Run(formatName(format)+" "+test.name, func(t *testing.T) {
				t.Parallel()
				sampled(t)
				r := openArchive(t, archive(t, &o, files), o.Password)
				like := optionsOf(t, r)
				if like.Solid != o.Solid || like.Password != o.Password || like.EncryptHeaders != o.EncryptHeaders ||
					like.Comment != o.Comment || like.Recovery != o.Recovery {
					t.Errorf("expected options like %+v, got: %+v", o, *like)
				}
				check := func(edit change, add, want []sample, least int) {
					t.Helper()
					b, err := rewrite(r, like, edit, add)
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					got := openArchive(t, b, o.Password)
					checkContents(t, got, want)
					if n := kept(t, r, got); n < least {
						t.Errorf("expected the packed data of %d files, got: %d", least, n)
					}
				}
				const packed = 6 // The files with data.
				check(nil, nil, files, packed)
				// A solid archive keeps the files before the change.
				after, end := packed-1, packed
				if o.Solid {
					after = 3
				}
				if o.Solid && format <= RAR15 {
					after, end = 0, 0
				}
				check(without("noise"), nil, slices.Delete(slices.Clone(files), 5, 6), after)
				check(nil, []sample{extra}, append(slices.Clone(files), extra), end)
				if o.Solid && format >= RAR20 {
					// The new file goes on from the files before it.
					b, err := rewrite(r, like, nil, []sample{{name: "words again", data: files[0].data}})
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					f := openArchive(t, b, o.Password).Files[len(files)]
					few := int64(200)
					if format <= RAR29 {
						few = 1000 // A match has at most 258 bytes.
					}
					if !f.Solid || f.PackedSize > few {
						t.Errorf("expected a solid file of few bytes, got: solid %v, %d bytes", f.Solid, f.PackedSize)
					}
				}
				renamed := slices.Clone(files)
				renamed[0].name = "dir/other.txt"
				check(func(h *FileHeader) bool {
					if h.Name == "words.txt" {
						h.Name = "dir/other.txt"
					}
					return true
				}, nil, renamed, packed-1)
			})
		}
	}
}

// TestCopyBytes checks the bytes of changed archives: the sample files without
// the noise, and with a new file. rars 0.13.6 writes the same ones when it
// deletes the file, and then adds the other.
func TestCopyBytes(t *testing.T) {
	t.Parallel()
	for _, test := range goldenCopies {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			sampled(t)
			if got := digest(goldenCopy(t, test.options)); got != test.digest {
				t.Errorf("expected %q, got: %q", test.digest, got)
			}
		})
	}
}

// goldenCopy changes an archive in two steps.
func goldenCopy(t testing.TB, o WriterOptions) []byte {
	t.Helper()
	b := goldenArchive(t, o, false)
	for _, add := range []bool{false, true} {
		r := openArchive(t, [][]byte{b}, o.Password)
		w, m, err := newMemoryWriter(optionsOf(t, r))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		w.random = func(b []byte) {
			for i := range b {
				b[i] = 0x5a
			}
		}
		for _, f := range r.Files {
			if f.Name == "noise" {
				continue
			}
			if err := w.Copy(f); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		if add {
			h := &FileHeader{Name: "new.txt", Modified: goldenTime(o.Format), HostOS: HostUnix, Attributes: 0o100644}
			out, err := w.CreateHeader(h)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if _, err := out.Write(words(20000)[9000:]); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		b = m.bytes()[0]
	}
	return b
}

// TestCopyWithoutPassword copies encrypted files with a Reader and a Writer that
// have no password.
func TestCopyWithoutPassword(t *testing.T) {
	t.Parallel()
	files := sampleFiles()
	for format := RAR13; format <= RAR70; format++ {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			b := archive(t, &WriterOptions{Format: format, Level: 1, Password: "sesame"}, files)
			got, err := rewrite(openArchive(t, b, ""), &WriterOptions{Format: format, Level: 1}, without("noise"), files[5:6])
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			want := append(slices.Delete(slices.Clone(files), 5, 6), files[5])
			r := openArchive(t, got, "sesame")
			checkContents(t, r, want)
			if f := r.Files[len(r.Files)-1]; f.Encrypted {
				t.Error("expected a new file without encryption, got: an encrypted one")
			}

			b = archive(t, &WriterOptions{Format: format, Level: 1, Password: "sesame", Solid: true}, files)
			o := &WriterOptions{Format: format, Level: 1, Solid: true}
			if format >= RAR20 {
				// A new file does not go on from data that nobody can read.
				got, err = rewrite(openArchive(t, b, ""), o, nil, []sample{{name: "new", data: words(3000)}})
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				checkContents(t, openArchive(t, got, "sesame"), append(slices.Clone(files), sample{name: "new", data: words(3000)}))
			}
			// A file of a solid archive has to be packed again.
			if _, err = rewrite(openArchive(t, b, ""), o, without("words.txt"), nil); !errors.Is(err, ErrPassword) {
				t.Errorf("expected %q, got: %v", ErrPassword, err)
			}
			o.Password = "sesame"
			if _, err = rewrite(openArchive(t, b, ""), o, without("words.txt"), nil); !errors.Is(err, ErrPassword) {
				t.Errorf("expected %q, got: %v", ErrPassword, err)
			}
		})
	}
}

// TestCopyMixed copies files that are encrypted and files that are not to one
// archive, and two files that depended on others.
func TestCopyMixed(t *testing.T) {
	t.Parallel()
	files := sampleFiles()
	for _, format := range []Format{RAR15, RAR20, RAR29, RAR50, RAR70} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			solid := openArchive(t, archive(t, &WriterOptions{Format: format, Level: 1, Solid: true}, files), "")
			sealed := openArchive(t, archive(t, &WriterOptions{Format: format, Level: 1, Password: "sesame"}, files), "")
			w, m, err := newMemoryWriter(&WriterOptions{Format: format, Level: 1, Password: "sesame"})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			// The last file comes first, so it is packed again.
			want := []sample{files[7], files[0], files[5], files[1]}
			for _, f := range []*File{solid.Files[7], solid.Files[0], sealed.Files[5], sealed.Files[1]} {
				if err := w.Copy(f); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			r := openArchive(t, m.bytes(), "sesame")
			checkContents(t, r, want)
			for i, sealed := range []bool{false, false, true, true} {
				if r.Files[i].Encrypted != sealed {
					t.Errorf("file %d: expected encryption %v, got: %v", i, sealed, r.Files[i].Encrypted)
				}
			}
		})
	}
}

// TestCopyVolumes copies files from volumes to one archive, and back.
func TestCopyVolumes(t *testing.T) {
	t.Parallel()
	files := sampleFiles()
	for _, format := range []Format{RAR13, RAR15, RAR20, RAR29, RAR50, RAR70} {
		for _, password := range []string{"", "sesame"} {
			if format == RAR13 && password != "" {
				continue
			}
			t.Run(formatName(format)+" "+password, func(t *testing.T) {
				t.Parallel()
				files := files
				if format == RAR13 {
					files = files[:1]
				}
				o := &WriterOptions{Format: format, Level: 1, Password: password, VolumeSize: 4000}
				set := openArchive(t, archive(t, o, files), password)
				one, err := rewrite(set, optionsOf(t, set), nil, nil)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				r := openArchive(t, one, password)
				if r.Volume {
					t.Error("expected an archive in one piece, got: a volume")
				}
				checkContents(t, r, files)
				if plain := openArchive(t, archive(t, &WriterOptions{Format: format, Level: 1}, files), ""); password == "" && kept(t, plain, r) != kept(t, plain, plain) {
					t.Error("expected the packed data of the files, got: other data")
				}
				back := optionsOf(t, r)
				back.VolumeSize = 3000
				b, err := rewrite(r, back, nil, nil)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if len(b) < 3 {
					t.Errorf("expected some volumes, got: %d", len(b))
				}
				for i, v := range b {
					if len(v) > 3000 {
						t.Errorf("volume %d: expected at most 3000 bytes, got: %d", i, len(v))
					}
				}
				checkContents(t, openArchive(t, b, password), files)
			})
		}
	}
}

// TestCopyCommentVolumes cuts the comment of a file into volumes, and reads it.
func TestCopyCommentVolumes(t *testing.T) {
	t.Parallel()
	w, m, err := newMemoryWriter(nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	comment := string(words(3000))
	if _, err := w.CreateHeader(&FileHeader{Name: "a", Comment: comment}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := errors.Join(addFiles(w, sampleFiles()[:1]), w.Close()); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	b, err := rewrite(openArchive(t, m.bytes(), ""), &WriterOptions{VolumeSize: 700}, nil, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if got, err := openArchive(t, b, "").Files[0].ReadComment(); got != comment || err != nil {
		t.Errorf("expected a comment of %d bytes, got: %d, %v", len(comment), len(got), err)
	}
}

// TestCopyRARLAB copies archives of the programs of RARLAB, and compares the
// headers of the files.
func TestCopyRARLAB(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		names    []string
		password string
	}{
		{names: []string{"rar14-comment.rar"}},
		{names: []string{"rar14-password.rar"}, password: "password"},
		{names: []string{"rar250-recovery.rar"}},
		{names: []string{"rar250-solid.rar"}},
		{names: []string{"rar300-ppmd.rar"}},
		{names: []string{"rar300-with-comment.rar"}},
		{names: []string{"rar420-times.rar"}},
		{names: []string{"rar5-filter-delta.rar"}},
		{names: []string{"rar5-flat-links.rar"}},
		{names: []string{"rar5-volumes.part1.rar", "rar5-volumes.part2.rar", "rar5-volumes.part3.rar"}},
		{names: []string{"rar723-comment.rar"}},
	} {
		t.Run(test.names[0], func(t *testing.T) {
			t.Parallel()
			r := openArchive(t, readTestdata(t, test.names...), test.password)
			o := optionsOf(t, r)
			b, err := rewrite(r, o, nil, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			got := openArchive(t, b, test.password)
			if len(got.Files) != len(r.Files) {
				t.Fatalf("expected %d files, got: %d", len(r.Files), len(got.Files))
			}
			for i, f := range got.Files {
				a, b := fmt.Sprintf("%+v", r.Files[i].FileHeader), fmt.Sprintf("%+v", f.FileHeader)
				if a != b {
					t.Errorf("expected %s, got: %s", a, b)
				}
				if !bytes.Equal(packedBytes(t, r.Files[i]), packedBytes(t, f)) {
					t.Errorf("%s: expected its packed data, got: other data", f.Name)
				}
				x, xerr := readFile(r.Files[i])
				y, yerr := readFile(f)
				if !bytes.Equal(x, y) || (xerr == nil) != (yerr == nil) {
					t.Errorf("%s: expected %d bytes and %v, got: %d bytes and %v", f.Name, len(x), xerr, len(y), yerr)
				}
			}
			x, _ := r.ReadComment()
			y, err := got.ReadComment()
			if err != nil || x != y {
				t.Errorf("expected comment %q, got: %q, %v", x, y, err)
			}
		})
	}
}

// goOnCases are the ways to add files after the copy of a solid archive of RAR 2.0
// to 4.x.
var goOnCases = []WriterOptions{
	{}, {Level: 1}, {Level: 2}, {Level: 5}, {Coding: CodingPPMd}, {Coding: CodingLZ},
	{Coding: CodingLZ, Filter: Filter{Kind: FilterNone}}, {Coding: CodingLZ, Filter: Filter{Kind: FilterE8}},
	{Coding: CodingPPMd, Filter: Filter{Kind: FilterE8}}, {Password: "sesame"}, {VolumeSize: 9000}, {Dictionary: 1 << 20},
}

// eachGoOn copies solid archives, adds files, and hands the volumes to check. The
// new files go on from the copy if solid is true.
func eachGoOn(t *testing.T, check func(t *testing.T, o *WriterOptions, volumes [][]byte, files []sample, solid bool)) {
	t.Helper()
	samples := sampleFiles()
	wave := samples[6]
	type source struct {
		name   string
		format Format
		b      []byte
		// The archive ends in a way that nothing can go on from.
		closed bool
	}
	sources := []source{
		{name: "rar250-solid", format: RAR20, b: readTestdata(t, "rar250-solid.rar")[0]},
		{name: "rar300-ppmd", format: RAR29, b: readTestdata(t, "rar300-ppmd.rar")[0]},
		{name: "rar300-x86", format: RAR29, b: readTestdata(t, "rar300-rarvm-x86-e8e9.rar")[0]},
		{name: "rar20 text", format: RAR20, b: archive(t, &WriterOptions{Format: RAR20, Solid: true}, samples[:2])[0]},
		{name: "rar20 audio", format: RAR20, b: archive(t, &WriterOptions{Format: RAR20, Solid: true}, []sample{samples[0], wave})[0]},
		{name: "rar29 text", format: RAR29, b: archive(t, &WriterOptions{Format: RAR29, Solid: true}, samples[:2])[0]},
		{name: "rar29 stored", format: RAR29, b: archive(t, &WriterOptions{Format: RAR29, Store: true}, samples[:1])[0], closed: true},
		{name: "rar29 lz", format: RAR29, b: archive(t, &WriterOptions{Format: RAR29, Solid: true, Coding: CodingLZ}, samples)[0]},
		{name: "rar29 ppmd", format: RAR29, b: archive(t, &WriterOptions{Format: RAR29, Solid: true, Coding: CodingPPMd}, samples)[0]},
	}
	for _, src := range sources {
		r := openArchive(t, [][]byte{src.b}, "")
		var files []sample
		var last []byte
		for _, f := range r.Files {
			b, err := readFile(f)
			if err != nil {
				t.Fatalf("%s: expected no error, got: %v", src.name, err)
			}
			files = append(files, sample{name: f.Name, dir: f.Dir, data: b})
			if len(b) > 0 {
				last = b[:min(len(b), 20000)]
			}
		}
		for i, o := range goOnCases {
			if src.format == RAR20 && (o.Coding != CodingAuto || o.Filter.Kind != FilterAuto) {
				continue
			}
			t.Run(fmt.Sprintf("%s %d", src.name, i), func(t *testing.T) {
				t.Parallel()
				sampled(t)
				o.Format, o.Solid = src.format, true
				add := []sample{
					{name: "new/none"}, {name: "new/last", data: last}, {name: "new/words", data: words(9000)[2000:]},
					{name: "new/noise", data: noise(3000)}, {name: "new/wave", data: wave.data[:8000]}, {name: "new/code", data: code(9000)},
				}[i%2:]
				b, err := rewrite(r, &o, nil, add)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				alone := o.Coding == CodingPPMd && o.Filter.Kind == FilterE8
				check(t, &o, b, append(slices.Clone(files), add...), !src.closed && !alone && o.Dictionary == 0)
			})
		}
	}
}

// TestCopyGoOn adds files after the copy of a solid archive.
func TestCopyGoOn(t *testing.T) {
	t.Parallel()
	eachGoOn(t, func(t *testing.T, o *WriterOptions, volumes [][]byte, files []sample, solid bool) {
		t.Helper()
		r := openArchive(t, volumes, o.Password)
		checkContents(t, r, files)
		i := slices.IndexFunc(r.Files, func(f *File) bool {
			return strings.HasPrefix(f.Name, "new/") && (f.UnpackedSize > 0 || f.coder.coded())
		})
		// The file after a stored one starts a new stream.
		if f := r.Files[i]; f.coder.coded() && f.Solid != solid {
			t.Errorf("%s: expected a file that goes on: %v, got: %v", f.Name, solid, f.Solid)
		}
	})
}

// TestRARLABGoOn lets rar test the archives of TestCopyGoOn. It skips without rar.
func TestRARLABGoOn(t *testing.T) {
	t.Parallel()
	needRAR(t)
	eachGoOn(t, func(t *testing.T, o *WriterOptions, volumes [][]byte, _ []sample, _ bool) {
		t.Helper()
		dir := t.TempDir()
		for i, b := range volumes {
			name := "a.rar"
			if i > 0 {
				name = fmt.Sprintf("a.r%02d", i-1)
			}
			writeFile(t, dir, name, b)
		}
		runRAR(t, dir, "t", "-idq", "-y", "-p"+cmp.Or(o.Password, "none"), "a.rar")
	})
}

// TestCopyHeader changes everything that a header of a copy can change.
func TestCopyHeader(t *testing.T) {
	t.Parallel()
	fine := time.Date(2023, 3, 4, 5, 6, 7, 123456700, time.Local)
	for format := RAR13; format <= RAR70; format++ {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			r := openArchive(t, archive(t, &WriterOptions{Format: format, Level: 1}, sampleFiles()[:1]), "")
			w, m, err := newMemoryWriter(optionsOf(t, r))
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			h := r.Files[0].FileHeader
			h.Name, h.Comment = "ab/zwölf Приве́т 日本 😀.txt", "a new comment"
			h.HostOS, h.Attributes = HostUnix, 0o100600
			h.Modified = fine.Truncate(2 * time.Second)
			// RAR 2.9 cannot hold these times next to a comment.
			if format >= RAR50 {
				h.Modified, h.Created, h.Accessed = fine, fine.Add(time.Second), fine.Add(-time.Hour)
			}
			if err := errors.Join(w.CopyHeader(&h, r.Files[0]), w.Close()); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			got := openArchive(t, m.bytes(), "").Files[0]
			if got.Name != h.Name {
				t.Errorf("expected %q, got: %q", h.Name, got.Name)
			}
			if !got.Modified.Equal(h.Modified) || !got.Created.Equal(h.Created) || !got.Accessed.Equal(h.Accessed) {
				t.Errorf("expected %v, %v, %v, got: %v, %v, %v", h.Modified, h.Created, h.Accessed, got.Modified, got.Created, got.Accessed)
			}
			if format >= RAR20 && (got.HostOS != HostUnix || got.Attributes != h.Attributes) {
				t.Errorf("expected mode %o, got: %v %o", h.Attributes, got.HostOS, got.Attributes)
			}
			if c, err := got.ReadComment(); c != h.Comment || err != nil {
				t.Errorf("expected %q, got: %q, %v", h.Comment, c, err)
			}
			if !bytes.Equal(packedBytes(t, r.Files[0]), packedBytes(t, got)) {
				t.Error("expected the packed data of the file, got: other data")
			}

			// The comment stays with the file.
			b, err := rewrite(openArchive(t, m.bytes(), ""), &WriterOptions{Format: format}, nil, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if c, err := openArchive(t, b, "").Files[0].ReadComment(); c != h.Comment || err != nil {
				t.Errorf("expected %q, got: %q, %v", h.Comment, c, err)
			}
			if !bytes.Equal(slices.Concat(b...), slices.Concat(m.bytes()...)) {
				t.Error("expected the same archive, got: another one")
			}
		})
	}
}

// strange50 gives an archive with parts that this package does not know: a
// record, bytes after the name, and two services after the first file.
func strange50(t testing.TB) []byte {
	t.Helper()
	data := []byte("the data of a file")
	put := func(b []byte, h *header50, data []byte) []byte {
		h.size = int64(len(data))
		return append(append(b, h.image()...), data...)
	}
	file := func(name string) *header50 {
		f := fileFields{name: name, unpacked: int64(len(data)), crc: crc32.ChecksumIEEE(data), attr: 0o100644, host: host50Unix}
		return &header50{kind: head50File, flags: hfl50Data, specific: f.image()}
	}
	b := []byte(sig50)
	b = put(b, &header50{kind: head50Main, specific: []byte{0}}, nil)
	h := file("a;3")
	h.flags |= hfl50Extra | 1<<6
	h.specific = append(h.specific, "tail"...)
	h.extra = appendRecord(h.extra, 0x55, []byte("unknown"))
	h.extra = appendRecord(h.extra, extra50Version, []byte{0, 4})
	h.extra = append(h.extra, 0x7f, 1, 2) // A record that does not fit.
	b = put(b, h, data)
	s := service50("STM", 3, crc32.ChecksumIEEE([]byte("abc")), []byte(":stream"))
	s.flags |= 1 << 5
	b = put(b, s, []byte("abc"))
	b = put(b, service50("ACL", 5000, 0, nil), noise(5000))
	b = put(b, file("b"), data)
	b = put(b, service50("RR", 3, 0, []byte{3}), []byte("bad"))
	return put(b, &header50{kind: head50End, specific: []byte{0}}, nil)
}

// strange29 is strange50 for RAR 2.9, with a block of an owner of RAR 2.0.
func strange29(t testing.TB) []byte {
	t.Helper()
	data := []byte("the data of a file")
	b := append([]byte(sig15), mainHeader15(0)...)
	put := func(r *record15, data []byte) {
		r.format, r.method = RAR29, 0x30
		r.packed, r.unpacked, r.crc = int64(len(data)), int64(len(data)), crc32.ChecksumIEEE(data)
		h, err := r.image()
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		b = append(append(b, h...), data...)
	}
	put(&record15{kind: head15File, name: "a", host: host15Unix, attr: 0o100644, extra: []byte("tail"), flags: 0x2000}, data)
	put(&record15{kind: head15NewSub, name: "STM", extra: []byte(":stream"), flags: skip15}, []byte("abc"))
	put(&record15{kind: head15NewSub, name: "ACL"}, noise(5000))
	owner := head15(18, head15Sub, long15|skip15, 18)
	owner = binary.LittleEndian.AppendUint32(owner, 9)
	owner = append(owner, 1, 1, 0, 4, 0, 5, 0) // The names have 4 and 5 bytes.
	owner = append(owner, "root"+"wheel"...)
	sum15(owner, len(owner))
	b = append(b, owner...)
	put(&record15{kind: head15File, name: "b", host: host15Unix, attr: 0o100644}, data)
	return append(b, endHeader15()...)
}

// TestCopyUnknown copies what the package does not know.
func TestCopyUnknown(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		archive []byte
		has     []string
	}{
		{"rar50", strange50(t), []string{"a;3tail", "\x55unknown", "\x7f\x01\x02", "STM", "abc", "ACL", string(noise(5000))}},
		{"rar29", strange29(t), []string{"atail", "STM:stream", "abc", "ACL", string(noise(5000)), "rootwheel"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			r := openArchive(t, [][]byte{test.archive}, "")
			one, err := rewrite(r, optionsOf(t, r), nil, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			at := 0
			for _, s := range test.has {
				i := bytes.Index(one[0][at:], []byte(s))
				if i < 0 {
					t.Fatalf("expected %q after %d bytes, got: none", s[:min(len(s), 10)], at)
				}
				at += i
			}
			// The blocks go away with their file.
			got, err := rewrite(r, optionsOf(t, r), func(h *FileHeader) bool { return h.Name == "b" }, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if len(got[0]) > 500 {
				t.Errorf("expected an archive without the services, got: %d bytes", len(got[0]))
			}
			// They go on in another volume, and come together again.
			o := optionsOf(t, r)
			o.VolumeSize = 700
			set, err := rewrite(r, o, nil, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if len(set) < 7 {
				t.Errorf("expected at least 7 volumes, got: %d", len(set))
			}
			again, err := rewrite(openArchive(t, set, ""), optionsOf(t, r), nil, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if !bytes.Equal(again[0], one[0]) {
				t.Errorf("expected the same archive after volumes, got: another one of %d and not %d bytes", len(again[0]), len(one[0]))
			}
		})
	}
}

// TestCopyVersion renames an old copy of a file, whose number is not part of its
// name in RAR 5.
func TestCopyVersion(t *testing.T) {
	t.Parallel()
	r := openArchive(t, [][]byte{strange50(t)}, "")
	if f := r.Files[0]; f.Name != "a;3;4" || f.Version != 4 {
		t.Fatalf("expected version 4 of a;3, got: %q %d", f.Name, f.Version)
	}
	for name, version := range map[string]uint64{"c;7": 7, "c": 0} {
		b, err := rewrite(r, &WriterOptions{}, func(h *FileHeader) bool {
			h.Name = name
			return h.Version == 4
		}, nil)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if f := openArchive(t, b, "").Files[0]; f.Name != name || f.Version != version {
			t.Errorf("expected %q %d, got: %q %d", name, version, f.Name, f.Version)
		}
	}
}

// TestCopyNewVersion gives a version to a file, and another one to an old copy.
// rar must list the names with it.
func TestCopyNewVersion(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			o := &WriterOptions{Format: format}
			b := archive(t, o, sampleFiles()[:1])
			name := openArchive(t, b, "").Files[0].Name
			for _, version := range []uint64{3, 12} {
				var err error
				b, err = rewrite(openArchive(t, b, ""), o, func(h *FileHeader) bool {
					h.Version = version
					return true
				}, nil)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				exp := fmt.Sprintf("%s;%d", name, version)
				if f := openArchive(t, b, "").Files[0]; f.Name != exp || f.Version != version {
					t.Errorf("expected %q %d, got: %q %d", exp, version, f.Name, f.Version)
				}
			}
			needRAR(t)
			dir := t.TempDir()
			writeFile(t, dir, "a.rar", b[0])
			runRAR(t, dir, "t", "-ver", "a.rar")
			if got := runRAR(t, dir, "lb", "-ver", "a.rar"); strings.TrimSpace(got) != name+";12" {
				t.Errorf("expected %q, got: %q", name+";12", got)
			}
		})
	}
}

// TestCopyLink changes the target of a link. A link to a file that is gone stays.
func TestCopyLink(t *testing.T) {
	t.Parallel()
	w, m, err := newMemoryWriter(nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := addFiles(w, sampleFiles()[:1]); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, h := range []*FileHeader{
		{Name: "soft", Link: LinkSymlink, Linkname: "words.txt"},
		{Name: "hard", Link: LinkHard, Linkname: "words.txt"},
	} {
		if _, err := w.CreateHeader(h); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	r := openArchive(t, m.bytes(), "")
	b, err := rewrite(r, nil, func(h *FileHeader) bool {
		if h.Link == LinkSymlink {
			h.Linkname = "elsewhere/x"
		}
		return h.Name != "words.txt"
	}, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	got := openArchive(t, b, "")
	for i, want := range []string{"elsewhere/x", "words.txt"} {
		if got.Files[i].Linkname != want {
			t.Errorf("expected %q, got: %q", want, got.Files[i].Linkname)
		}
	}
	if got.Files[0].UnpackedSize != 11 {
		t.Errorf("expected size 11, got: %d", got.Files[0].UnpackedSize)
	}
}

func TestCopyErrors(t *testing.T) {
	t.Parallel()
	source := func(format Format) *Reader {
		return openArchive(t, archive(t, &WriterOptions{Format: format, Level: 1}, sampleFiles()), "")
	}
	for _, test := range []struct {
		name string
		from Format
		o    WriterOptions
		edit func(h *FileHeader)
	}{
		{"other family", RAR29, WriterOptions{Format: RAR50}, nil},
		{"older family", RAR15, WriterOptions{Format: RAR13}, nil},
		{"kind", RAR50, WriterOptions{}, func(h *FileHeader) { h.Dir = true }},
		{"link", RAR50, WriterOptions{}, func(h *FileHeader) { h.Link = LinkSymlink }},
		{"target", RAR50, WriterOptions{}, func(h *FileHeader) { h.Linkname = "a" }},
		{"old target", RAR29, WriterOptions{Format: RAR29}, func(h *FileHeader) { h.Linkname = "a" }},
		{"empty name", RAR50, WriterOptions{}, func(h *FileHeader) { h.Name = "" }},
		{"name", RAR50, WriterOptions{}, func(h *FileHeader) { h.Name = "a/../b" }},
		{"drive", RAR29, WriterOptions{Format: RAR29}, func(h *FileHeader) { h.Name = "c:a" }},
		{"long name", RAR13, WriterOptions{Format: RAR13}, func(h *FileHeader) { h.Name = strings.Repeat("a", 256) }},
		{"created", RAR20, WriterOptions{Format: RAR20}, func(h *FileHeader) { h.Created = sampleTime }},
		{"old time", RAR29, WriterOptions{Format: RAR29}, func(h *FileHeader) { h.Modified = time.Unix(0, 0) }},
		{"time", RAR50, WriterOptions{}, func(h *FileHeader) { h.Modified = time.Unix(1<<50, 0) }},
		{"comment", RAR29, WriterOptions{Format: RAR29, Password: "a", EncryptHeaders: true}, func(h *FileHeader) { h.Comment = "a" }},
		{"volume comment", RAR50, WriterOptions{VolumeSize: 1000}, func(h *FileHeader) { h.Comment = "a" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			w, _, err := newMemoryWriter(&test.o)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			f := source(test.from).Files[0]
			h := f.FileHeader
			if test.edit != nil {
				test.edit(&h)
			}
			if err := w.CopyHeader(&h, f); !errors.Is(err, ErrOption) {
				t.Errorf("expected %q, got: %v", ErrOption, err)
			}
			if err := w.Close(); err != nil && test.o.VolumeSize == 0 {
				t.Errorf("expected no error, got: %v", err)
			}
			if err := w.Copy(f); !errors.Is(err, errWriterClosed) {
				t.Errorf("expected %q, got: %v", errWriterClosed, err)
			}
		})
	}
	// A file with a part that is missing has no data to copy.
	volumes := archive(t, &WriterOptions{Level: 1, VolumeSize: 4000}, sampleFiles())
	r := openArchive(t, volumes[:1], "")
	w, _, err := newMemoryWriter(nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := w.Copy(r.Files[len(r.Files)-1]); !errors.Is(err, ErrVolume) {
		t.Errorf("expected %q, got: %v", ErrVolume, err)
	}
}

// TestCopySource reports an error of the archive that a copy comes from.
func TestCopySource(t *testing.T) {
	t.Parallel()
	b := archive(t, &WriterOptions{Level: 1}, sampleFiles())[0]
	broken := &faultySource{r: bytes.NewReader(b)}
	r, err := NewReader(broken, int64(len(b)), nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	w, _, err := newMemoryWriter(nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := w.Copy(r.Files[0]); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	broken.err = errors.New("the disk is gone")
	if err := w.Close(); !errors.Is(err, broken.err) {
		t.Errorf("expected %q, got: %v", broken.err, err)
	}
}

type faultySource struct {
	r   io.ReaderAt
	err error
}

func (b *faultySource) ReadAt(p []byte, off int64) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	return b.r.ReadAt(p, off) //nolint:wrapcheck // the test compares the error as it is
}

// TestRARLABCopy lets the rar of RARLAB test archives that copies are in, and
// copies archives that it wrote.
func TestRARLABCopy(t *testing.T) {
	t.Parallel()
	needRAR(t)
	files := sampleFiles()
	add := []sample{{name: "new.txt", data: words(40000)[7000:]}}
	dir := t.TempDir()
	for _, f := range files {
		if !f.dir {
			writeFile(t, dir, filepath.Base(f.name), f.data)
		}
	}
	for i, args := range [][]string{
		{}, {"-s"}, {"-psesame"}, {"-hpsesame", "-s"}, {"-v6000b"}, {"-v6000b", "-s"}, {"-rr5", "-htb", "-tsm1"}, {"-m0", "-ts+", "-ow"}, {"-ma5", "-md1m", "-s", "-m5"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			name := fmt.Sprintf("a%d.rar", i)
			runRAR(t, dir, append(append([]string{"a", "-idq", "-y"}, args...), name, "words.txt", "empty", "code.bin", "noise", "wave", "again.txt")...)
			var volumes [][]byte
			if strings.Contains(strings.Join(args, ""), "-v") {
				names, _ := filepath.Glob(filepath.Join(dir, fmt.Sprintf("a%d.part*.rar", i)))
				slices.Sort(names)
				for _, n := range names {
					volumes = append(volumes, loadFile(t, dir, filepath.Base(n)))
				}
			} else {
				volumes = [][]byte{loadFile(t, dir, name)}
			}
			password := ""
			if strings.Contains(strings.Join(args, ""), "sesame") {
				password = "sesame"
			}
			r := openArchive(t, volumes, password)
			for j, edit := range []change{nil, without("noise"), without("words.txt"), func(h *FileHeader) bool {
				h.Name = "ö/" + h.Name
				return true
			}} {
				b, err := rewrite(r, optionsOf(t, r), edit, add)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				checkRAR(t, dir, fmt.Sprintf("b%d-%d.rar", i, j), b[0], password)
			}
		})
	}
	for format := RAR15; format <= RAR70; format++ {
		for _, o := range []WriterOptions{{}, {Solid: true}, {Password: "sesame"}, {Password: "sesame", Solid: true}, {Recovery: 5}} {
			if o.Recovery != 0 && format < RAR20 {
				continue
			}
			t.Run(fmt.Sprintf("%s %v %q %d", formatName(format), o.Solid, o.Password, o.Recovery), func(t *testing.T) {
				t.Parallel()
				o.Format, o.Level = format, 1
				r := openArchive(t, archive(t, &o, files), o.Password)
				for j, edit := range []change{nil, without("dir/code.bin"), func(h *FileHeader) bool {
					h.Name = "ö/" + h.Name
					return true
				}} {
					b, err := rewrite(r, optionsOf(t, r), edit, add)
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					checkRAR(t, dir, fmt.Sprintf("c%d-%t-%s-%d-%d.rar", format, o.Solid, o.Password, o.Recovery, j), b[0], o.Password)
				}
			})
		}
	}
}

// checkRAR lets rar test and list an archive. It needs a password only if one is
// given.
func checkRAR(t *testing.T, dir, name string, b []byte, password string) {
	t.Helper()
	writeFile(t, dir, name, b)
	args := []string{"-idc"}
	if password != "" {
		args = append(args, "-p"+password)
	}
	if out := runRAR(t, dir, append([]string{"t"}, append(args, name)...)...); !strings.Contains(out, "All OK") {
		t.Errorf("%s: expected a good archive, got: %s", name, out)
	}
	runRAR(t, dir, append([]string{"lt"}, append(args, name)...)...)
}

// FuzzCopy copies the files of any archive. If the source reads well, the copy
// does too.
func FuzzCopy(f *testing.F) {
	for format := RAR13; format <= RAR50; format++ {
		f.Add(archive(f, &WriterOptions{Format: format, Level: 1, Solid: format%2 == 0}, sampleFiles()[:3])[0], uint8(0), false)
	}
	f.Add(strange50(f), uint8(2), false)
	f.Add(strange29(f), uint8(1), true)
	f.Add(readTestdata(f, "rar420-times.rar")[0], uint8(1), true)
	f.Fuzz(func(t *testing.T, b []byte, drop uint8, solid bool) {
		opts := &ReaderOptions{MaxDictionary: 4 << 20}
		r, err := NewReader(bytes.NewReader(b), int64(len(b)), opts)
		if err != nil || len(r.Files) > 20 {
			return
		}
		o, err := r.WriterOptions()
		if err != nil {
			return
		}
		o.Solid, o.Level, o.Dictionary, o.Recovery = solid, 1, 0, 0
		w, m, err := newMemoryWriter(o)
		if err != nil {
			return // The name of the archive is not good.
		}
		var want []*File
		read := map[*File][]byte{}
		for i, f := range r.Files {
			if f.UnpackedSize > 1<<20 {
				_ = w.Close()
				return
			}
			if i == int(drop)-1 || w.Copy(f) != nil {
				continue
			}
			want = append(want, f)
			if data, err := readFile(f); err == nil {
				read[f] = data
			}
		}
		// A new file goes on from the copies if it can.
		added := words(3000)
		if err := errors.Join(addFiles(w, []sample{{name: "new", data: added}}), w.Close()); err != nil {
			return
		}
		got, err := open(m.bytes(), opts)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if len(got.Files) != len(want)+1 {
			t.Fatalf("expected %d files, got: %d", len(want)+1, len(got.Files))
		}
		if b, err := readFile(got.Files[len(want)]); err != nil || !bytes.Equal(b, added) {
			t.Errorf("expected the %d bytes of the new file, got: %d, %v", len(added), len(b), err)
		}
		for i, f := range want {
			data, ok := read[f]
			if !ok {
				continue
			}
			if b, err := readFile(got.Files[i]); err != nil || !bytes.Equal(b, data) {
				t.Errorf("%q: expected %d bytes, got: %d, %v", f.Name, len(data), len(b), err)
			}
		}
	})
}
