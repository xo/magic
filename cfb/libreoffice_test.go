package cfb_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/sha1"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/xo/magic/cfb"
)

// The files of testdata were written by LibreOffice 26.8.3.1, from a text and
// a slide that were made for these tests.

// TestLibreOfficeThumbnail reads the thumbnail of a PowerPoint file that
// LibreOffice wrote: a DIB of 512 by 288 pixels with 24 bits for each pixel.
func TestLibreOfficeThumbnail(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("testdata", "libreoffice.ppt.gz"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if b, err = io.ReadAll(zr); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	data, err := open(t, b, cfb.Limits{}).ReadFile("\x05SummaryInformation")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	ps, err := cfb.ParsePropertySet(data)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	thumb, ok := ps.Thumbnail()
	if !ok || thumb.Tag != -1 || thumb.Format != cfb.CFDIB {
		t.Fatalf("expected a thumbnail with tag -1 and format %d, got: %v, %d and %d", cfb.CFDIB, ok, thumb.Tag, thumb.Format)
	}
	const width, height, header = 512, 288, 40
	if n := header + 3*width*height; len(thumb.Data) != n {
		t.Fatalf("expected %d bytes, got: %d", n, len(thumb.Data))
	}
	d := thumb.Data
	if size, w, h, bits := le.Uint32(d), le.Uint32(d[4:]), le.Uint32(d[8:]), le.Uint16(d[14:]); size != header || w != width || h != height || bits != 24 {
		t.Errorf("expected a header of %d bytes, %d by %d pixels and 24 bits, got: %d, %d by %d and %d", header, width, height, size, w, h, bits)
	}
	// The slide is white, with one word in black.
	white := bytes.Count(d[header:], []byte{0xFF})
	if n := len(d) - header; white == n || white < n*9/10 {
		t.Errorf("expected a white slide with a word, got: %d white bytes of %d", white, n)
	}
}

// TestLibreOfficeEncrypted reads the streams of a Word file that LibreOffice
// encrypted with the password "magic", and decrypts them with the standard
// encryption of [MS-OFFCRYPTO] 2.3.4.
func TestLibreOfficeEncrypted(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("testdata", "libreoffice-encrypted.docx"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	f := open(t, b, cfb.Limits{})
	info, err := f.ReadFile("EncryptionInfo")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	pkg, err := f.ReadFile("EncryptedPackage")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	// The version, the flags and the size of the header come first. The
	// header has the size of the key at byte 16. The verifier follows it,
	// with the size of the salt, then the salt.
	if minor := le.Uint16(info[2:]); minor != 2 {
		t.Fatalf("expected the standard encryption, version 2, got: %d", minor)
	}
	header := info[12:]
	keySize := le.Uint32(header[16:]) / 8
	verifier := header[le.Uint32(info[8:]):]
	salt := verifier[4 : 4+le.Uint32(verifier)]

	h := sha1.New()
	h.Write(salt)
	for _, u := range utf16.Encode([]rune("magic")) {
		h.Write(u16(u))
	}
	key := h.Sum(nil)
	for i := range uint32(50000) {
		h.Reset()
		h.Write(u32(i))
		h.Write(key)
		key = h.Sum(key[:0])
	}
	h.Reset()
	h.Write(key)
	h.Write(u32(0))
	key = h.Sum(nil)
	x := bytes.Repeat([]byte{0x36}, 64)
	for i, c := range key {
		x[i] ^= c
	}
	sum := sha1.Sum(x)
	block, err := aes.NewCipher(sum[:keySize])
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	size, data := le.Uint64(pkg), pkg[8:]
	for i := 0; i+aes.BlockSize <= len(data); i += aes.BlockSize {
		block.Decrypt(data[i:], data[i:])
	}
	zr, err := zip.NewReader(bytes.NewReader(data[:size]), int64(size))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	doc, err := zr.Open("word/document.xml")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	xml, err := io.ReadAll(doc)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if exp := "A sample text for the tests of magic."; !strings.Contains(string(xml), exp) {
		t.Errorf("expected the text %q in the document, got: %d bytes without it", exp, len(xml))
	}
}
