package container_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xo/magic/container"
)

// TestPrograms names the format of files that other programs wrote for these
// tests: calibre 9.19.0 the books, and LibreOffice 26.8.3.1 the Word file,
// which it encrypted. The tests of compress/huffcdic wrote sample.mobi.
func TestPrograms(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		file string
		want container.Format
	}{
		// A book with only the KF8 part.
		{filepath.Join("testdata", "calibre.azw3"), container.AZW3},
		// A book of version 6 with a KF8 part after a boundary, which the EXTH
		// record 121 gives.
		{filepath.Join("testdata", "calibre-both.mobi"), container.AZW3},
		// A book with no KF8 part, which libmagic names.
		{filepath.Join("..", "compress", "palmdoc", "testdata", "calibre.mobi"), container.Unknown},
		{filepath.Join("..", "compress", "huffcdic", "testdata", "sample.mobi"), container.Unknown},
		{filepath.Join("..", "cfb", "testdata", "libreoffice-encrypted.docx"), container.EncryptedOOXML},
	} {
		b, err := os.ReadFile(test.file)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		got, err := detect(b)
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.file, err)
		}
		if got != test.want {
			t.Errorf("%s: expected %q, got: %q", test.file, test.want, got)
		}
	}
}
