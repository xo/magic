package rar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
)

// combineOptions gives sets of options that mix what the Writer can do.
func combineOptions(f Format) []WriterOptions {
	all := []WriterOptions{
		{Format: f},
		{Format: f, Solid: true},
		{Format: f, Solid: true, Password: "sesame"},
		{Format: f, VolumeSize: 7000},
		{Format: f, Solid: true, SolidByVolume: true, VolumeSize: 7000},
	}
	if f >= RAR29 {
		all = append(all, WriterOptions{Format: f, Solid: true, Password: "sesame", EncryptHeaders: true, Recovery: 5})
	}
	for i := range all {
		all[i].PartNames = f == RAR29 && all[i].VolumeSize != 0
	}
	return all
}

// eachCombination calls run for each format from RAR 2.9 on, and each set of
// combineOptions, with an archive of metaFiles.
func eachCombination(t *testing.T, run func(t *testing.T, o WriterOptions, volumes [][]byte)) {
	t.Helper()
	for f := RAR29; f <= RAR70; f++ {
		for i, o := range combineOptions(f) {
			t.Run(fmt.Sprintf("%s %d", formatName(f), i), func(t *testing.T) {
				t.Parallel()
				sampled(t)
				run(t, o, metaArchive(t, &o))
			})
		}
	}
}

// changeMeta copies every file of an archive but the first, with a new file before
// the third. It gives a file a new owner, and the last copy a new stream.
func changeMeta(r *Reader, o *WriterOptions) ([][]byte, error) {
	w, m, err := newMemoryWriter(o)
	if err != nil {
		return nil, err
	}
	for i, f := range r.Files[1:] {
		if i == 2 {
			a, aerr := w.CreateHeader(&FileHeader{Name: "new", SolidStart: true})
			if err := put(a, aerr, words(3000)); err != nil {
				return nil, err
			}
			b, berr := w.CreateHeader(&FileHeader{Name: "stored", Store: true})
			if err := put(b, berr, words(4000)); err != nil {
				return nil, err
			}
		}
		h := f.FileHeader
		if h.Name == "empty" {
			h.Owner = &Owner{User: "somebody", Group: "else"}
		}
		if h.Name == "dir" {
			h.Owner = nil
		}
		if err := w.CopyHeader(&h, f); err != nil {
			return nil, err
		}
	}
	out, err := w.CreateStream("late")
	if err := errors.Join(put(out, err, []byte("a stream")), w.Close()); err != nil {
		return nil, err
	}
	return m.bytes(), nil
}

// put writes the data of an entry, if the Writer took its header.
func put(w io.Writer, err error, data []byte) error {
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err //nolint:wrapcheck // the error of the package, as it is
}

// TestCopyMetadata copies files with owners, streams and lists of access into
// archives with solid groups, stored files and volumes.
func TestCopyMetadata(t *testing.T) {
	t.Parallel()
	eachCombination(t, checkChangedMeta)
}

func checkChangedMeta(t *testing.T, o WriterOptions, volumes [][]byte) {
	r := openArchive(t, volumes, o.Password)
	w, err := changeMeta(r, &o)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	got := openArchive(t, w, o.Password)
	names := []string{"dir", "dir/ñandú 新建文本.txt", "new", "stored", "empty", "old.txt;3", "last"}
	if len(got.Files) != len(names) {
		t.Fatalf("expected %d files, got: %d", len(names), len(got.Files))
	}
	for i, f := range got.Files {
		if f.Name != names[i] {
			t.Fatalf("expected %q, got: %q", names[i], f.Name)
		}
		b, err := readFile(f)
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", f.Name, err)
		}
		if f.Name == "new" || f.Name == "stored" {
			continue
		}
		j := slices.IndexFunc(r.Files, func(g *File) bool { return g.Name == f.Name })
		want := r.Files[j]
		x, err := readFile(want)
		if err != nil || !bytes.Equal(b, x) {
			t.Errorf("%s: expected %d bytes, got: %d, %v", f.Name, len(x), len(b), err)
		}
		x, xerr := want.ReadACL()
		b, berr := f.ReadACL()
		if err := errors.Join(xerr, berr); err != nil || !bytes.Equal(b, x) {
			t.Errorf("%s: expected a list of %d bytes, got: %d, %v", f.Name, len(x), len(b), err)
		}
		owner := want.Owner
		switch f.Name {
		case "empty":
			owner = &Owner{User: "somebody", Group: "else"}
		case "dir":
			owner = nil
		}
		if (owner == nil) != (f.Owner == nil) || owner != nil && *owner != *f.Owner {
			t.Errorf("%s: expected owner %+v, got: %+v", f.Name, owner, f.Owner)
		}
		streams := len(want.Streams)
		if f.Name == "last" {
			streams++
		}
		if len(f.Streams) != streams {
			t.Fatalf("%s: expected %d streams, got: %d", f.Name, streams, len(f.Streams))
		}
		for k, s := range f.Streams {
			b, err := readStream(s)
			x := []byte("a stream")
			if k < len(want.Streams) {
				if x, xerr = readStream(want.Streams[k]); xerr != nil {
					t.Errorf("expected no error, got: %v", xerr)
				}
			}
			if err != nil || !bytes.Equal(b, x) {
				t.Errorf("%s%s: expected %d bytes, got: %d, %v", f.Name, s.Name, len(x), len(b), err)
			}
		}
	}
}

// TestRARLABCombine lets rar test the archives of TestCopyMetadata.
func TestRARLABCombine(t *testing.T) {
	t.Parallel()
	needRAR(t)
	eachCombination(t, func(t *testing.T, o WriterOptions, volumes [][]byte) {
		b, err := changeMeta(openArchive(t, volumes, o.Password), &o)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		dir := t.TempDir()
		for i := range b {
			writeFile(t, dir, fmt.Sprintf("a.part%02d.rar", i+1), b[i])
		}
		args := []string{"t", "-idq"}
		if o.Password != "" {
			args = append(args, "-p"+o.Password)
		}
		runRAR(t, dir, append(args, "a.part01.rar")...)
	})
}

// TestRARLABDelete lets rar delete a file from an archive of the Writer. rar drops the
// recovery record and the quick-open record only if their headers tell it to.
func TestRARLABDelete(t *testing.T) {
	t.Parallel()
	needRAR(t)
	for _, format := range []Format{RAR50, RAR70} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			o := WriterOptions{Format: format, Store: true, Recovery: 10, QuickOpen: true}
			b := goldenArchive(t, o, false)
			writeFile(t, dir, "a.rar", b)
			runRAR(t, dir, "d", "-idq", "a.rar", openArchive(t, [][]byte{b}, "").Files[0].Name)
			runRAR(t, dir, "t", "-idq", "a.rar")
		})
	}
}
