package rar

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"testing"
	"time"
)

// commentArchive gives an archive of files with comments of many sizes. The
// comments change the checksums, so each header needs other bytes at its end.
func commentArchive(t testing.TB, o *WriterOptions) []byte {
	t.Helper()
	w, m, err := newMemoryWriter(o)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for i := range 12 {
		f, err := w.CreateHeader(&FileHeader{Name: fmt.Sprintf("file%d", i), Comment: string(words(1 + i*i*100)), Modified: sampleTime.Truncate(2 * time.Second)})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := f.Write(words(100 * i)); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return m.bytes()[0]
}

// checkComments looks at the checksum and the comment of each file header.
func checkComments(t *testing.T, r *Reader, files int, want func(i int) string) {
	t.Helper()
	if len(r.Files) != files {
		t.Fatalf("expected %d files, got: %d", files, len(r.Files))
	}
	for i, f := range r.Files {
		head := f.coder.(*coder15).first.head
		if want, got := binary.LittleEndian.Uint16(head), uint16(crc32.ChecksumIEEE(head[2:])); got != want {
			t.Errorf("%s: expected the checksum %04x of the whole header, got: %04x", f.Name, want, got)
		}
		if got, err := f.ReadComment(); err != nil || got != want(i) {
			t.Errorf("%s: expected a comment of %d bytes, got: %d, %v", f.Name, len(want(i)), len(got), err)
		}
		if _, err := readFile(f); err != nil {
			t.Errorf("%s: expected no error, got: %v", f.Name, err)
		}
	}
}

// TestFileComment holds that the checksum of a header with a comment is that of
// the whole header too, also in a copy with another name or another comment (D76).
func TestFileComment(t *testing.T) {
	t.Parallel()
	first := func(i int) string { return string(words(1 + i*i*100)) }
	for _, o := range commentOptions() {
		t.Run(fmt.Sprintf("%s %q %t", formatName(o.Format), o.Password, o.Solid), func(t *testing.T) {
			t.Parallel()
			r := openArchive(t, [][]byte{commentArchive(t, &o)}, o.Password)
			checkComments(t, r, 12, first)
			for name, edit := range map[string]func(i int, h *FileHeader){
				"copy":    func(int, *FileHeader) {},
				"name":    func(_ int, h *FileHeader) { h.Name = "ö/" + h.Name },
				"comment": func(i int, h *FileHeader) { h.Comment = fmt.Sprint("new ", i) },
			} {
				w, m, err := newMemoryWriter(optionsOf(t, r))
				if err != nil {
					t.Fatalf("%s: expected no error, got: %v", name, err)
				}
				for i, f := range r.Files[1:] { // The files of a solid archive are packed again.
					h := f.FileHeader
					edit(i+1, &h)
					if err := w.CopyHeader(&h, f); err != nil {
						t.Fatalf("%s: expected no error, got: %v", name, err)
					}
				}
				if err := w.Close(); err != nil {
					t.Fatalf("%s: expected no error, got: %v", name, err)
				}
				checkComments(t, openArchive(t, m.bytes(), o.Password), 11, func(i int) string {
					if name == "comment" {
						return fmt.Sprint("new ", i+1)
					}
					return first(i + 1)
				})
			}
		})
	}
}

func commentOptions() []WriterOptions {
	formats := []Format{RAR15, RAR20, RAR29}
	list := make([]WriterOptions, 0, 2*len(formats))
	for _, format := range formats {
		list = append(list, WriterOptions{Format: format, Level: 1}, WriterOptions{Format: format, Level: 1, Solid: true, Password: "sesame"})
	}
	return list
}

// TestCommentTimes holds that a copy that gets a comment loses the record of its
// times, as a new file with a comment has none.
func TestCommentTimes(t *testing.T) {
	t.Parallel()
	fine := time.Date(2023, 3, 4, 5, 6, 7, 123456700, time.Local)
	add := func(created time.Time) (*File, error) {
		w, m, err := newMemoryWriter(&WriterOptions{Format: RAR29})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := w.CreateHeader(&FileHeader{Name: "a", Modified: fine, Created: created}); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		f := openArchive(t, m.bytes(), "").Files[0]
		if w, m, err = newMemoryWriter(&WriterOptions{Format: RAR29}); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		h := f.FileHeader
		h.Comment = "a comment"
		if err := w.CopyHeader(&h, f); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		return openArchive(t, m.bytes(), "").Files[0], nil
	}
	f, err := add(time.Time{})
	if want := fine.Truncate(2 * time.Second); err != nil || !f.Modified.Equal(want) {
		t.Errorf("expected the time %v, got: %+v, %v", want, f, err)
	}
	if _, err := add(fine); !errors.Is(err, ErrOption) {
		t.Errorf("expected %v, got: %v", ErrOption, err)
	}
}

// TestRARLABFileComment lets rar test archives with comments of files. It skips
// without rar.
func TestRARLABFileComment(t *testing.T) {
	t.Parallel()
	needRAR(t)
	dir := t.TempDir()
	for i, o := range commentOptions() {
		checkRAR(t, dir, fmt.Sprintf("a%d.rar", i), commentArchive(t, &o), o.Password)
	}
}
