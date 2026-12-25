//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package disk

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"slices"
	"testing"
	"unicode/utf16"

	"github.com/xo/magic/walk"
)

// gptTestPart is a partition of a disk of a test.
type gptTestPart struct {
	typ  [16]byte
	name string
	data []byte
}

// gptTestDisk writes a disk with a protective MBR, a GPT of 4 entries and the
// partitions, which start at sector 4.
func gptTestDisk(parts ...gptTestPart) []byte {
	const entries, entry = 4, 128
	table := make([]byte, entries*entry)
	var body []byte
	for i, p := range parts {
		e := table[i*entry:]
		first := 3 + len(body)/szSector
		body = append(body, p.data...)
		body = append(body, make([]byte, -len(body)&(szSector-1))...)
		copy(e, p.typ[:])
		e[16] = byte(i + 1)
		binary.LittleEndian.PutUint64(e[32:], uint64(first))
		binary.LittleEndian.PutUint64(e[40:], uint64(2+len(body)/szSector))
		for j, u := range utf16.Encode([]rune(p.name)) {
			binary.LittleEndian.PutUint16(e[56+2*j:], u)
		}
	}
	mbr := make([]byte, szSector)
	copy(mbr[446:], "\x00\x00\x02\x00\xEE\xFF\xFF\xFF\x01\x00\x00\x00\xFF\xFF\xFF\xFF")
	mbr[510], mbr[511] = 0x55, 0xAA
	h := make([]byte, szSector)
	copy(h, "EFI PART\x00\x00\x01\x00")
	binary.LittleEndian.PutUint32(h[12:], 92)
	binary.LittleEndian.PutUint64(h[24:], 1)
	binary.LittleEndian.PutUint64(h[72:], 2)
	binary.LittleEndian.PutUint32(h[80:], entries)
	binary.LittleEndian.PutUint32(h[84:], entry)
	binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(table))
	binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
	return slices.Concat(mbr, h, table, body)
}

// linuxType is the type of a partition with a file system of Linux.
var linuxType = [16]byte{0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4}

func TestEFIGPTFiles(t *testing.T) {
	t.Parallel()
	// binwalk leaves the last sector of the last partition out of the match,
	// so 7z gets a disk without it.
	one, two := bytes.Repeat([]byte("one!"), 1024), bytes.Repeat([]byte("two!"), 2048)
	for _, test := range []struct {
		name  string
		parts []gptTestPart
		want  map[string]string
	}{
		{"two", []gptTestPart{{linuxType, "root", one}, {gptAPFS, "", two}}, map[string]string{"0.root.img": string(one), "1.apfs": string(two[:7680])}},
		{"folder", []gptTestPart{{linuxType, "../a/b", one}, {gptUFS, "", two}}, map[string]string{"0...": "folder", "0.../a": "folder", "0.../a/b.img": string(one), "1.ufs": string(two[:7680])}},
		{"one", []gptTestPart{{linuxType, "é", two}}, map[string]string{"0.é.img": string(two[:7680])}},
		{"small", []gptTestPart{{linuxType, "", one}}, nil},
		{"archive", []gptTestPart{{linuxType, "", append([]byte("hsqs"), two...)}}, nil},
	} {
		got := diskMembers(t, gptTestDisk(test.parts...), "efigpt")
		if len(got) != len(test.want) {
			t.Errorf("%s: expected %d files, got: %d", test.name, len(test.want), len(got))
		}
		compareMembers(t, got, test.want)
	}

	files := []apfsTestFile{{parent: inoRoot, name: "hello.txt", mode: modeRegular, data: []byte("hello\n")}}
	b := append(apfsImage(files), make([]byte, szSector)...)
	for _, typ := range [][16]byte{gptAPFS, linuxType} {
		compareMembers(t, diskMembers(t, gptTestDisk(gptTestPart{typ, "", b}), "efigpt"), map[string]string{"hello.txt": "hello\n"})
	}
}

func FuzzEFIGPT(f *testing.F) {
	f.Add(gptTestDisk(gptTestPart{linuxType, "a", make([]byte, 5000)}, gptTestPart{gptMicrosoft[1], "b", make([]byte, 5000)}))
	f.Add(gptTestDisk(gptTestPart{gptMicrosoft[1], "a", bytes.Repeat([]byte("\xEB\x3C\x90mkfs.fat\x00\x02\x04\x01\x00\x02\x00\x02"), 500)}))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if len(b) > 1<<20 {
			return
		}
		// The checksums are right, so that the extractor reads the table.
		b = bytes.Clone(b)
		if len(b) > 2*szSector {
			h := b[szSector:]
			size, table := binary.LittleEndian.Uint32(h[12:]), binary.LittleEndian.Uint64(h[72:])*szSector
			n := uint64(binary.LittleEndian.Uint32(h[80:])) * uint64(binary.LittleEndian.Uint32(h[84:]))
			if size <= szSector && table < 1<<30 && n < 1<<30 && table+n <= uint64(len(b)) {
				binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(b[table:table+n]))
				copy(h[16:], "\x00\x00\x00\x00")
				binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h[:size]))
			}
		}
		n := 0
		for e, err := range walk.WalkBytes(context.Background(), b, walk.WithFormats("efigpt")) {
			if err != nil {
				return
			}
			for _, err := range e.Members(context.Background()) {
				if n++; n > 1000 || err != nil {
					return
				}
			}
		}
	})
}
