package palmdoc

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// TestMOBI decodes the text of testdata/calibre.mobi, a MOBI book that
// calibre 9.19.0 made from a page of random words. The expected checksum is
// the one of the text that calibre itself reads from the book.
func TestMOBI(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("testdata", "calibre.mobi"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	be := binary.BigEndian
	// record returns record i of the Palm database.
	record := func(i int) []byte {
		end := len(b)
		if i+1 < int(be.Uint16(b[76:])) {
			end = int(be.Uint32(b[78+8*(i+1):]))
		}
		return b[be.Uint32(b[78+8*i:]):end]
	}
	head := record(0)
	if typ := be.Uint16(head); typ != 2 {
		t.Fatalf("expected the compression type 2, got: %d", typ)
	}
	length, count, size := int(be.Uint32(head[4:])), int(be.Uint16(head[8:])), int(be.Uint16(head[10:]))
	flags := be.Uint16(head[0xF2:])
	var text []byte
	for i := range count {
		src := trim(record(i+1), flags)
		start := len(text)
		if text, err = Decode(text, src, size); err != nil {
			t.Fatalf("record %d: expected no error, got: %v", i+1, err)
		}
		if got, want := len(text)-start, min(size, length-start); got != want {
			t.Errorf("record %d: expected %d bytes, got: %d", i+1, want, got)
		}
	}
	sum := sha256.Sum256(text)
	if want, got := "79381604611498f5f922974e9de1b54360192464a9dd023f6d860f617e52130e", hex.EncodeToString(sum[:]); got != want {
		t.Errorf("expected the checksum %s, got: %s of %d bytes", want, got, len(text))
	}
}

// trim removes the trailing entries of a text record, which the extra data
// flags of the MOBI header name. Each entry ends with its size, and the
// entry of bit 0, the bytes of a character that the record cuts, comes first.
func trim(rec []byte, flags uint16) []byte {
	for f := flags >> 1; f != 0; f >>= 1 {
		if f&1 == 0 {
			continue
		}
		size := 0
		for i, shift := len(rec)-1, 0; shift < 28; i, shift = i-1, shift+7 {
			size |= int(rec[i]&0x7F) << shift
			if rec[i]&0x80 != 0 {
				break
			}
		}
		rec = rec[:len(rec)-size]
	}
	if flags&1 != 0 {
		rec = rec[:len(rec)-int(rec[len(rec)-1]&3)-1]
	}
	return rec
}
