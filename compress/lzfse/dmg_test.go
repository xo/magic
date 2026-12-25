package lzfse

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// diskFile takes the disk of testdata/hdiutil.dmg, which hdiutil of macOS
// then compresses.
var diskFile = flag.String("disk", "", "write the disk of testdata/hdiutil.dmg to this file")

// The sizes of the disk of testdata/hdiutil.dmg. hdiutil makes chunks of 2048
// sectors, so the disk has two chunks, and the last one has 4 sectors.
const (
	sectorSize   = 512
	chunkSectors = 2048
	lastSectors  = 4
)

// The types of chunk of the table of blocks of a DMG file.
const (
	chunkLZFSE = 0x80000007
	chunkEnd   = 0xFFFFFFFF
)

// hdiutilDisk returns the bytes of the disk of testdata/hdiutil.dmg. The
// first chunk holds text, random bytes, a long run of zeros, short patterns
// and copies from far back. The last chunk has fewer than 4096 bytes.
func hdiutilDisk() []byte {
	head := text(40000, 7)
	b := make([]byte, 0, (chunkSectors+lastSectors)*sectorSize)
	b = append(b, head...)
	b = append(b, random(3000, 8)...)
	b = append(b, make([]byte, 300000)...)
	// From over 300000 bytes back, which LZFSE cannot reach, then from 34000.
	b = append(b, head...)
	b = append(b, head[6000:20000]...)
	for i := 1; len(b) < 500000; i++ {
		b = append(b, bytes.Repeat(head[i:i+i%90], 20)...)
	}
	b = append(b, make([]byte, chunkSectors*sectorSize-len(b))...)
	return append(b, text(lastSectors*sectorSize, 9)...)
}

// TestHdiutil reads testdata/hdiutil.dmg, which hdiutil of macOS 15.8.3 wrote
// from the bytes of hdiutilDisk, with this command:
//
//	hdiutil convert disk.raw -srcimagekey diskimage-class=CRawDiskImage -format ULFO -o hdiutil.dmg
//
// The disk has no file system, so the file holds no name, owner or date.
// The test decodes each chunk, and checks the disk and each checksum that
// hdiutil wrote: the one of the compressed data, the one of the table of
// blocks, and the one of the checksums of the tables. Each one is a CRC-32.
// go test -run TestHdiutil -disk <file> writes the disk.
func TestHdiutil(t *testing.T) {
	t.Parallel()
	want := hdiutilDisk()
	if *diskFile != "" {
		if err := os.WriteFile(*diskFile, want, 0o644); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	b, err := os.ReadFile(filepath.Join("testdata", "hdiutil.dmg"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	be := binary.BigEndian
	koly := b[len(b)-512:]
	if string(koly[:4]) != "koly" {
		t.Fatalf("expected the trailer koly, got: %q", koly[:4])
	}
	check := func(name string, data []byte, want uint32) {
		if got := crc32.ChecksumIEEE(data); got != want {
			t.Errorf("%s: expected the checksum %#x, got: %#x", name, want, got)
		}
	}
	check("data", b[be.Uint64(koly[24:]):][:be.Uint64(koly[32:])], be.Uint32(koly[88:]))
	// The disk has one table of blocks, the first value of the key blkx.
	_, table, _ := strings.Cut(string(b[be.Uint64(koly[216:]):][:be.Uint64(koly[224:])]), "<key>blkx</key>")
	_, table, _ = strings.Cut(table, "<data>")
	table, _, _ = strings.Cut(table, "</data>")
	mish, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(table), ""))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	disk := make([]byte, 0, len(want))
	var magics []uint32
	chunks := 0
	for c := mish[204:]; be.Uint32(c) != chunkEnd; c = c[40:] {
		if typ := be.Uint32(c); typ != chunkLZFSE {
			t.Fatalf("expected a chunk %#x, got: %#x", uint32(chunkLZFSE), typ)
		}
		sector, size := be.Uint64(c[8:]), int(be.Uint64(c[16:]))*sectorSize
		if sector*sectorSize != uint64(len(disk)) {
			t.Fatalf("expected a chunk at byte %d, got: sector %d", len(disk), sector)
		}
		src := b[be.Uint64(c[24:]):][:be.Uint64(c[32:])]
		m, _ := blocks(t, src)
		magics = append(magics, m...)
		start := len(disk)
		if disk, err = Decode(disk, src, size); err != nil {
			t.Fatalf("sector %d: expected no error, got: %v", sector, err)
		}
		if n := len(disk) - start; n != size {
			t.Fatalf("sector %d: expected %d bytes, got: %d", sector, size, n)
		}
		chunks++
	}
	check("table of blocks", disk, be.Uint32(mish[72:]))
	check("tables", mish[72:76], be.Uint32(koly[360:]))
	if chunks != 2 {
		t.Errorf("expected 2 chunks, got: %d", chunks)
	}
	for _, k := range []uint32{magicV2, magicLZVN} {
		if !slices.Contains(magics, k) {
			t.Errorf("expected a block %#x, got: %#x", k, magics)
		}
	}
	if !bytes.Equal(disk, want) {
		t.Errorf("the disk differs from the input of hdiutil")
	}
}
