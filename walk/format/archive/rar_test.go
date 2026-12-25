//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package archive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/xo/magic/compress/rar"
	"github.com/xo/magic/walk"
)

// rarTestFile is an entry of an archive that the tests make.
type rarTestFile struct {
	rar.FileHeader

	data string
}

// makeRAR returns an archive that holds files.
func makeRAR(t *testing.T, opts rar.WriterOptions, files ...rarTestFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := rar.NewWriter(&buf, &opts)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, f := range files {
		fw, err := w.CreateHeader(&f.FileHeader)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if f.data == "" {
			continue
		}
		if _, err := fw.Write([]byte(f.data)); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return buf.Bytes()
}

func rarFile(name, data string) rarTestFile {
	return rarTestFile{FileHeader: rar.FileHeader{Name: name}, data: data}
}

// rarLink returns a symbolic link of Unix.
func rarLink(name, target string) rarTestFile {
	return rarTestFile{FileHeader: rar.FileHeader{
		Name: name, Link: rar.LinkSymlink, Linkname: target, HostOS: rar.HostUnix, Attributes: 0o120777,
	}}
}

// TestRARExtract extracts an archive of each format at an offset, with bytes
// after it. The folder of a file needs no entry. RAR 1.3 has no marker of the
// end, so rars reads the bytes after such an archive as a header, and fails.
func TestRARExtract(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("a line of text\n", 500)
	for _, f := range []rar.Format{rar.RAR13, rar.RAR15, rar.RAR20, rar.RAR29, rar.RAR50, rar.RAR70} {
		for _, solid := range []bool{false, true} {
			data := makeRAR(t, rar.WriterOptions{Format: f, Level: 3, Solid: solid},
				rarFile("a.txt", text), rarFile("dir/b.txt", text), rarFile("nil", ""),
				rarTestFile{FileHeader: rar.FileHeader{Name: "none", Dir: true}})
			if f != rar.RAR13 {
				data = append(data, noise(50)...)
			}
			_, lines := walkOne(t, slices.Concat(noise(33), data), "rar")
			check(t, lines, "a.txt -rw-r--r-- "+text, "dir drwxr-xr-x", "dir/b.txt -rw-r--r-- "+text, "nil -rw-r--r-- ", "none drwxr-xr-x")
		}
	}
}

// TestRARLinks holds that a link gives no member, as in binwalk-ng.
func TestRARLinks(t *testing.T) {
	t.Parallel()
	for _, f := range []rar.Format{rar.RAR29, rar.RAR50} {
		data := makeRAR(t, rar.WriterOptions{Format: f}, rarFile("a", "the data"), rarLink("link", "a"), rarFile("z", "more"))
		_, lines := walkOne(t, data, "rar")
		check(t, lines, "a -rw-r--r-- the data", "z -rw-r--r-- more")
	}
}

// TestRARNames holds that a backslash of a name before RAR 5 is a part of the
// name of the file, and that each byte that is not UTF-8 becomes U+FFFD.
func TestRARNames(t *testing.T) {
	t.Parallel()
	data := makeRAR(t, rar.WriterOptions{Format: rar.RAR13}, rarFile("d+e", "1"), rarFile("x\xff\xffy", "2"))
	data = bytes.Replace(data, []byte("d+e"), []byte(`d\e`), 1)
	_, lines := walkOne(t, data, "rar")
	check(t, lines, `d\e -rw-r--r-- 1`, "x\ufffd\ufffdy -rw-r--r-- 2")
	for name, exp := range map[string]string{
		"../../up": "up", "/abs//./file": "abs/file", "a/b/../c": "a/c", "..": "", strings.Repeat("n", 255): strings.Repeat("n", 255),
	} {
		if got, ok := rarName(&rar.File{FileHeader: rar.FileHeader{Name: name}}); !ok || got != exp {
			t.Errorf("expected %q, got: %q", exp, got)
		}
	}
	for _, name := range []string{"a\x00b", strings.Repeat("n", 256)} {
		if got, ok := rarName(&rar.File{FileHeader: rar.FileHeader{Name: name}}); ok {
			t.Errorf("expected no name, got: %q", got)
		}
	}
}

// TestRARFails holds that an archive with one entry that fails gives no
// member, and that the limit of the output stops an archive.
func TestRARFails(t *testing.T) {
	t.Parallel()
	opts := rar.WriterOptions{Store: true}
	good := makeRAR(t, opts, rarFile("a", "first"), rarFile("b", "second"))
	for name, data := range map[string][]byte{
		"password":     makeRAR(t, rar.WriterOptions{Password: "secret"}, rarFile("a", "first")),
		"headers":      makeRAR(t, rar.WriterOptions{Password: "secret", EncryptHeaders: true}, rarFile("a", "first")),
		"checksum":     bytes.Replace(good, []byte("second"), []byte("sEcond"), 1),
		"twice":        makeRAR(t, opts, rarFile("a", "first"), rarFile("a", "second")),
		"under a file": makeRAR(t, opts, rarFile("a", "first"), rarFile("a/b", "second")),
		"only empty":   makeRAR(t, opts, rarFile("a", "")),
		"only a link":  makeRAR(t, opts, rarLink("a", "b")),
		"limit":        makeRAR(t, rar.WriterOptions{}, rarFile("a", strings.Repeat("a", 1<<16+1))),
		"cut":          good[:20],
	} {
		var got error
		for e, err := range walk.WalkBytes(context.Background(), data, walk.WithFormats("rar"), walk.WithMaxOutput(1<<16)) {
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			for m, err := range e.Members(context.Background()) {
				if m != nil {
					t.Errorf("%s: expected no member, got: %q", name, m.Name)
				}
				got = err
			}
		}
		if !errors.Is(got, walk.ErrNotExtracted) {
			t.Errorf("%s: expected %q, got: %q", name, walk.ErrNotExtracted, fmt.Sprint(got))
		}
	}
}

// TestRARDryRun holds the size of an extraction with no output, which is that
// of the match. RAR 1.3 has no marker of the end.
func TestRARDryRun(t *testing.T) {
	t.Parallel()
	for f, exp := range map[rar.Format]bool{rar.RAR13: false, rar.RAR29: true} {
		data := makeRAR(t, rar.WriterOptions{Format: f}, rarFile("a", "the data"))
		r := extractRAR(slices.Concat(noise(9), data, noise(9)), 9, nil)
		if !r.OK || r.HasSize != exp || exp && r.Size != len(data) {
			t.Errorf("expected a size to be %t and %d bytes, got: %+v", exp, len(data), r)
		}
	}
	if r := extractRAR([]byte("short"), 9, nil); r.OK {
		t.Errorf("expected no extraction, got: %+v", r)
	}
}

// TestRARLongLink holds the limit of the target of a link that the walker
// decodes and does not write.
func TestRARLongLink(t *testing.T) {
	t.Parallel()
	for n, exp := range map[int]bool{0: true, 100: true, maxRARLink - 1: true, maxRARLink: false} {
		if got := checkRARLink(bytes.NewReader(make([]byte, n))); got != exp {
			t.Errorf("%d bytes: expected %t, got: %t", n, exp, got)
		}
	}
}
