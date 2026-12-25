package diff

import (
	"archive/zip"
	"bytes"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// oddNames are paths of 8 bytes that 7z writes at another path, or that are
// not valid UTF-8.
var oddNames = []string{
	"d/ABCDEF", "../ABCDE", "d/../ABC", "d/./ABCD", "d//ABCDE", "/ABCDEFG", "d/ABCD/.", "d/ABC/..",
	"d/../../", "./ABCDEF", "../../..", "d/ABCDE/", "d/... AB", "d\\ABCDE", "a:*?<>|\"",
	"\xff\xfeABCDEF"[:8], "ABC\xe2\x82ABC", "\xed\xa0\x80ABCDE", "\xef\x80\x80ABCDE", "\x01\x02ABCDEF",
}

// oddTargets are targets of 8 bytes for a link. 7z cuts a target at a NUL,
// writes a file when the target starts with one, and makes no link that goes
// up.
var oddTargets = []string{
	"ABCDEFGH", "ABC\x00DEFG", "\x00ABCDEFG", "\xff\xfeABCDEF"[:8], "/ABCDEFG", "a/../ABC", "../\x00ABCD",
	"a\x00/../AB", "/\x00ABCDEF", "//a//b//", "./ABCDEF", "a\\..\\AB", "////////",
}

// TestWalkSevenZipNames writes a file and a folder with odd names in archives
// of cramfs, zip, cpio and 7-Zip, and links with odd targets in a 7-Zip
// archive. The walker writes them at the paths of binwalk-ng, which extracts
// these formats with 7z. It skips without 7z.
func TestWalkSevenZipNames(t *testing.T) {
	t.Parallel()
	bw := oracle.OpenBinwalk(t)
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	dir := t.TempDir()
	const name, folder, target = "NAMENAME", "FOLDERXX", "TARGETXX"
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(filepath.Join(src, folder), 0o755); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, f := range []string{name, "zz"} {
		if err := os.WriteFile(filepath.Join(src, f), []byte("the data of "+f), 0o644); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	links := filepath.Join(dir, "links")
	if err := os.Mkdir(links, 0o755); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(links, "link")); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	wide := func(s string) []byte {
		units := utf16.Encode([]rune(s))
		b := make([]byte, 0, 2*len(units))
		for _, u := range units {
			b = append(b, byte(u), byte(u>>8))
		}
		return b
	}
	seven, link := sevenZipAdd(t, src, "-m0=Copy", "-mhc=off"), sevenZipAdd(t, links, "-m0=Copy", "-mhc=off")
	archives := map[string]func(t *testing.T, old, odd string) []byte{
		"7zip": func(t *testing.T, old, odd string) []byte {
			return editSevenZip(t, seven, wide(old), wide(odd))
		},
		"zip": func(t *testing.T, old, odd string) []byte {
			var buf bytes.Buffer
			w := zip.NewWriter(&buf)
			for _, f := range []string{name, folder, "zz"} {
				h := &zip.FileHeader{Name: f}
				h.SetMode(0o644)
				if f == old {
					h.Name = odd
				}
				if f == folder {
					h.SetMode(fs.ModeDir | 0o755)
				}
				// CreateRaw keeps the name as it is.
				if _, err := w.CreateRaw(h); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			return buf.Bytes()
		},
		"cpio": func(_ *testing.T, old, odd string) []byte {
			var b []byte
			for i, f := range []string{name, folder, "zz", "TRAILER!!!"} {
				mode, data := 0o100644, "the data"
				if f == folder {
					mode, data = 0o040755, ""
				}
				if i == 3 {
					mode, data = 0, ""
				}
				if f == old {
					f = odd
				}
				b = append(b, "070701"...)
				for _, v := range []int{i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(f) + 1, 0} {
					b = fmt.Appendf(b, "%08x", v)
				}
				b = append(b, f+"\x00"...)
				b = append(b, make([]byte, -len(b)&3)...)
				b = append(b, data...)
				b = append(b, make([]byte, -len(b)&3)...)
			}
			return b
		},
	}
	if mkfs, err := exec.LookPath("mkfs.cramfs"); err == nil {
		img := filepath.Join(dir, "image.cramfs")
		if out, err := exec.Command(mkfs, src, img).CombinedOutput(); err != nil {
			t.Fatalf("mkfs.cramfs: %v: %s", err, out)
		}
		b, err := os.ReadFile(img)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		archives["cramfs"] = func(_ *testing.T, old, odd string) []byte {
			return bytes.Replace(b, []byte(old), []byte(odd), 1)
		}
	}
	for format, write := range archives {
		for _, odd := range oddNames {
			for _, old := range []string{name, folder} {
				t.Run(fmt.Sprintf("%s/%s/%q", format, old, odd), func(t *testing.T) {
					t.Parallel()
					in := corpus.Input{Name: t.Name(), Data: write(t, old, odd)}
					if msg := extractCompare(bw, t.TempDir(), 0, in, []string{format}); msg != "" {
						t.Error(msg)
					}
				})
			}
		}
	}
	for _, odd := range oddTargets {
		t.Run(fmt.Sprintf("link/%q", odd), func(t *testing.T) {
			t.Parallel()
			sum := func(s string) []byte {
				c := crc32.ChecksumIEEE([]byte(s))
				return []byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24)}
			}
			b := editSevenZip(t, link, sum(target), sum(odd))
			copy(b[32:], odd)
			if msg := extractCompare(bw, t.TempDir(), 0, corpus.Input{Name: t.Name(), Data: b}, []string{"7zip"}); msg != "" {
				t.Error(msg)
			}
		})
	}
}
