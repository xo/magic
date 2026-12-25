//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// This file extracts an EFI GPT disk as 7z does, which binwalk-ng runs on
// it. It copies what 7-Zip 26.06 writes, not its code: the rules here come
// from what 7z wrote for disks that were made to test it.

package disk

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/xo/magic/walk"
)

// szPart is one partition that 7z reports for a disk.
type szPart struct {
	name  string // the path of the item, as 7z gives it
	ext   string // the extension that 7z gives the partition
	start int    // the offset of the partition, which can be past the end
	end   int
}

// data is the bytes of p that the disk holds. 7z writes a partition that
// goes past the end of the disk up to the end.
func (p szPart) data(disk []byte) []byte {
	return disk[min(p.start, len(disk)):min(p.end, len(disk))]
}

// szSector is the size of a sector. binwalk-ng looks for the header of the
// table after 512 bytes, and 7z opens no disk with another size.
const szSector = 512

// extractEFIGPT writes what 7z writes for the disk at off.
//
//  1. A disk that is an ISO 9660 image too is an ISO 9660 image for 7z.
//  2. 7z rejects the table when one partition is not valid. It then reads
//     the partitions of the MBR.
//  3. When the disk has one partition, 7z opens the partition as an archive,
//     and writes the files in it. The walker does that for an APFS
//     container. For another format that 7z opens, it writes nothing.
func extractEFIGPT(data []byte, off int, out *walk.Output) walk.Extraction {
	disk := data[off:]
	if _, ok := efiGPTSize(disk); !ok {
		return walk.Extraction{}
	}
	if out == nil {
		return walk.Extraction{OK: true}
	}
	if len(disk) >= isoMagicEnd && string(disk[isoMagicEnd-5:isoMagicEnd]) == "CD001" {
		for _, s := range walk.Signatures() {
			if s.Name != "iso9660" || s.Extract == nil {
				continue
			}
			if r := s.Extract(data, off, nil); r.OK {
				return s.Extract(data, off, out)
			}
		}
	}
	parts, ok := gptParts(disk)
	if !ok {
		// 7z takes the file system in the first sector before the MBR.
		if szBootExt(disk) == "fat" {
			return walk.Extraction{}
		}
		if parts, ok = mbrParts(disk); !ok {
			return walk.Extraction{}
		}
	}
	return writeParts(disk, parts, out)
}

// isoMagicEnd is the end of the magic "CD001" in an ISO 9660 image.
const isoMagicEnd = 0x8001 + 5

// writeParts writes the partitions of disk to out. A partition with no
// extension is the rest of the disk after the last partition of an MBR, and
// does not count as a partition.
func writeParts(disk []byte, parts []szPart, out *walk.Output) walk.Extraction {
	if len(parts) == 1 || len(parts) == 2 && parts[1].ext == "" {
		b := parts[0].data(disk)
		switch parts[0].ext {
		case "apfs":
			return extractAPFS(b, 0, out)
		case "fat", "hfsx", "ntfs":
			return walk.Extraction{}
		}
		if len(b) > apfsBlock && string(b[objSize:objSize+4]) == "NXSB" {
			if r := extractAPFS(b, 0, nil); r.OK {
				return extractAPFS(b, 0, out)
			}
		} else if szOpens(b) {
			return walk.Extraction{}
		}
	}
	for _, p := range parts {
		if !szCreate(out, p.name, p.data(disk)) {
			return walk.Extraction{}
		}
	}
	return walk.Extraction{OK: true}
}

// gptParts reads the partitions of the GPT of disk, whose checksums are
// valid. It is false when 7z rejects the table: for a disk of less than 8192
// bytes, a header that is not at block 1, a table that overlaps the header, an entry of an unusual size, too
// many entries, and a partition with no block or with a block past the largest
// offset.
func gptParts(disk []byte) ([]szPart, bool) {
	const (
		minDisk            = 8192
		minEntry, maxEntry = 128, 4096
		maxEntries         = 1 << 16
		maxLBA             = 1<<54 - 1
	)
	if len(disk) < minDisk {
		return nil, false
	}
	h := disk[szSector:]
	table := binary.LittleEndian.Uint64(h[72:])
	count, size := int(binary.LittleEndian.Uint32(h[80:])), int(binary.LittleEndian.Uint32(h[84:]))
	if binary.LittleEndian.Uint64(h[24:]) != 1 || table < 2 ||
		size < minEntry || size > maxEntry || count > maxEntries {
		return nil, false
	}
	// efiGPTSize holds that the table is inside the disk.
	entries := disk[int(table)*szSector:][:count*size]
	var parts []szPart
	for ; len(entries) > 0; entries = entries[size:] {
		e := entries[:minEntry]
		if [16]byte(e) == ([16]byte{}) {
			continue
		}
		first, last := binary.LittleEndian.Uint64(e[32:]), binary.LittleEndian.Uint64(e[40:])
		if last < first || last > maxLBA {
			return nil, false
		}
		p := szPart{start: szOffset(first), end: szOffset(last + 1)}
		p.ext = gptExt([16]byte(e), p.data(disk))
		p.name = strconv.Itoa(len(parts))
		if name := szUTF16(e[56:128]); name != "" {
			p.name += "." + name
		}
		p.name += "." + p.ext
		parts = append(parts, p)
	}
	return parts, true
}

// szOffset is the offset of a block, or the largest offset when it does not
// fit. A disk in memory is smaller, so the two are past its end.
func szOffset(lba uint64) int {
	const maxOffset = 1<<62 - 1
	return int(min(lba, maxOffset/szSector) * szSector)
}

// The types of partition that change the extension that 7z gives, in the
// order of their bytes on the disk.
var (
	gptMicrosoft = [][16]byte{
		// Microsoft Reserved, E3C9E316-0B5C-4DB8-817D-F92DF00215AE.
		{0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE},
		// Basic data, EBD0A0A2-B9E5-4433-87C0-68B6B72699C7.
		{0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7},
		// LDM metadata, 5808C8AA-7E8F-42E0-85D2-E1E90434CFB3.
		{0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3},
		// LDM data, AF9B60A0-1431-4F62-BC68-3311714A69AD.
		{0xA0, 0x60, 0x9B, 0xAF, 0x31, 0x14, 0x62, 0x4F, 0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD},
		// Windows Recovery, DE94BBA4-06D1-4D40-A16A-BFD50179D6AC.
		{0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC},
	}
	// FreeBSD UFS, 516E7CB6-6ECF-11D6-8FF8-00022D09712B.
	gptUFS = [16]byte{0xB6, 0x7C, 0x6E, 0x51, 0xCF, 0x6E, 0xD6, 0x11, 0x8F, 0xF8, 0x00, 0x02, 0x2D, 0x09, 0x71, 0x2B}
	// Apple HFS+, 48465300-0000-11AA-AA11-00306543ECAC.
	gptHFS = [16]byte{0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC}
	// Apple APFS, 7C3457EF-0000-11AA-AA11-00306543ECAC.
	gptAPFS = [16]byte{0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC}
)

// gptExt is the extension that 7z gives a partition of type typ. It reads
// the first sector only for the types of Microsoft.
func gptExt(typ [16]byte, part []byte) string {
	switch typ {
	case gptUFS:
		return "ufs"
	case gptHFS:
		return "hfsx"
	case gptAPFS:
		return "apfs"
	}
	for _, t := range gptMicrosoft {
		if t == typ {
			return szBootExt(part)
		}
	}
	return "img"
}

// szBootExt is the extension that 7z gives to a boot sector: "ntfs",
// "exfat", "fat", or "img" for any other sector.
func szBootExt(b []byte) string {
	if len(b) < szSector || b[510] != 0x55 || b[511] != 0xAA {
		return "img"
	}
	switch jump := b[0] == 0xE9 || b[0] == 0xEB && b[2] == 0x90; {
	case string(b[:11]) == "\xEB\x76\x90EXFAT   ":
		return "exfat"
	case jump && string(b[3:11]) == "NTFS    " && b[11] == 0:
		return "ntfs"
	case jump && szIsFAT(b):
		return "fat"
	}
	return "img"
}

// szIsFAT reports whether 7z takes the boot sector b as one of FAT. The
// jump at the start of b goes forward, past the parameters, or to its own
// start, or has an offset of 0.
func szIsFAT(b []byte) bool {
	const (
		maxCluster    = 1 << 18
		maxClusters16 = 0xFFF4
		maxClusters32 = 0x0FFFFFF5
		extendedSig   = 0x29
	)
	u16 := func(off int) uint64 { return uint64(binary.LittleEndian.Uint16(b[off:])) }
	u32 := func(off int) uint64 { return uint64(binary.LittleEndian.Uint32(b[off:])) }
	jump, target := int(int8(b[1])), 0
	target = jump + 2
	if b[0] == 0xE9 {
		jump = int(int16(u16(1)))
		target = jump + 3
	}
	sector, cluster := u16(11), uint64(b[13])
	switch sector {
	case 512, 1024, 2048, 4096:
	default:
		return false
	}
	if cluster == 0 || cluster&(cluster-1) != 0 || sector*cluster > maxCluster {
		return false
	}
	reserved, fats, root := u16(14), uint64(b[16]), u16(17)
	if reserved == 0 || fats == 0 || fats > 4 || root*32%sector != 0 {
		return false
	}
	total := u16(19)
	if total == 0 {
		total = u32(32)
	}
	fat, maxClusters, header := u16(22), uint64(maxClusters16), 38
	if fat == 0 {
		// FAT32: no root folder of a fixed size, version 0, and the
		// reserved bytes are 0.
		fat, maxClusters, header = u32(36), maxClusters32, 90
		if root != 0 || fat == 0 || fat >= 1<<24 || u16(42) != 0 || [12]byte(b[52:64]) != ([12]byte{}) {
			return false
		}
	} else if root == 0 {
		return false
	}
	past := target >= header
	if header == 38 && b[38] == extendedSig && target > header {
		past = target >= 62
	}
	if jump != 0 && target != 0 && !past {
		return false
	}
	used := reserved + fats*fat + root*32/sector
	return total >= used && (total-used)/cluster <= maxClusters
}

// mbrParts reads the partitions of the MBR of disk, as 7z does when it
// rejects the GPT. It is false when 7z rejects the MBR too, and when it holds
// an extended partition, whose partitions the walker does not read.
func mbrParts(disk []byte) ([]szPart, bool) {
	const (
		table, entry = 446, 16
		maxSector    = 1<<32 - 1
	)
	var parts []szPart
	next := 0 // the first sector that a partition can take
	for i := range 4 {
		e := disk[table+i*entry:][:entry]
		typ := e[4]
		if typ == 0 {
			continue
		}
		start, count := int(binary.LittleEndian.Uint32(e[8:])), int(binary.LittleEndian.Uint32(e[12:]))
		if e[0]&0x7F != 0 || !szCHS(e[1:4]) || !szCHS(e[5:8]) ||
			start == 0 || start < next || count == 0 || start+count > maxSector {
			return nil, false
		}
		next = start + count
		p := szPart{start: start * szSector, end: next * szSector}
		b := p.data(disk)
		if (typ == 0x05 || typ == 0x0F) && len(b) >= szSector && b[510] == 0x55 && b[511] == 0xAA {
			return nil, false
		}
		p.ext = mbrExt(typ, b)
		p.name = strconv.Itoa(len(parts)) + "." + p.ext
		parts = append(parts, p)
	}
	if len(parts) == 0 {
		return nil, false
	}
	if end := next * szSector; end < len(disk) {
		parts = append(parts, szPart{name: strconv.Itoa(len(parts)), start: end, end: len(disk)})
	}
	return parts, true
}

// szCHS reports whether 7z takes b as an address of a cylinder, a head and a
// sector. A sector counts from 1, and the address of no sector is all zeros.
func szCHS(b []byte) bool {
	return b[1]&0x3F != 0 || b[0] == 0 && b[1] == 0 && b[2] == 0
}

// mbrExt is the extension that 7z gives a partition of an MBR.
func mbrExt(typ byte, part []byte) string {
	switch typ {
	case 0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E, 0x11, 0x14, 0x16, 0x1B, 0x1C, 0x1E:
		return "fat"
	case 0x07:
		return szBootExt(part)
	case 0x27:
		return "ntfs"
	case 0x8E:
		return "lvm"
	}
	return "img"
}

// szMagics are the signatures of the formats of 7z that start at any offset
// of a stream, as "7z i" lists them. The formats of programs, such as ELF and
// PE, are not here, because 7z does not open them in a partition.
var szMagics = []struct {
	off   int // the offset of the signature in the format
	magic string
	check func([]byte) bool // whether the format is valid, or nil
}{
	{off: 0, magic: "7z\xBC\xAF\x27\x1C"},
	{off: 32, magic: "NXSB\x00"},
	{off: 0, magic: "!<arch>\n"},
	{off: 0, magic: "MSCF\x00\x00\x00\x00"},
	{off: 0, magic: "ITSF\x03\x00\x00\x00\x60\x00\x00\x00"},
	{off: 0, magic: "ITOLITLS\x01\x00\x00\x00\x28\x00\x00\x00"},
	{off: 0, magic: "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"},
	{off: 0, magic: "07070"},
	{off: 16, magic: "Compressed ROMFS"},
	{off: 0, magic: "koly\x00\x00\x00\x04\x00\x00\x02\x00"},
	{off: 0, magic: "FLV\x01"},
	{off: 512, magic: "EFI PART\x00\x00\x01\x00", check: szHasGPT},
	{off: 32769, magic: "CD001"},
	{off: 32769, magic: "BEA01\x01\x00"},
	{off: 4096, magic: "gDla4\x00\x00\x00"},
	{off: 2, magic: "-lh"},
	{off: 0, magic: "SZDD\x88\xF0\x27\x33A"},
	{off: 3, magic: "NTFS    \x00", check: szHasMFT},
	{off: 4, magic: "\xEF\xBE\xAD\xDENullsoftInst"},
	{off: 0, magic: "\x8F\xAF\xAC\x84"},
	{off: 0, magic: "QFI\xFB\x00\x00\x00"},
	{off: 0, magic: "Rar!\x1A\x07"},
	{off: 0, magic: "\xED\xAB\xEE\xDB"},
	{off: 0, magic: "\x3A\xFF\x26\xED\x01\x00"},
	{off: 0, magic: "hsqs"}, {off: 0, magic: "sqsh"}, {off: 0, magic: "shsq"}, {off: 0, magic: "qshs"},
	{off: 0, magic: "\xBD\x86\x66\x3B\x76\x0D\x30\x40\xB7\x0E\xB5\x51\x9E\x2F\xC5\xA0"},
	{off: 0, magic: "\x8B\xA6\x3C\x4A\x23\x77\xFB\x48\x80\x3D\x57\x8C\xC1\xFE\xC4\x4D"},
	{off: 0, magic: "\xB9\x82\x91\x53\xB5\xAB\x91\x43\xB6\x9A\xE3\xA9\x43\xF7\x2F\xCC"},
	{off: 16, magic: "\xD9\x54\x93\x7A\x68\x04\x4A\x44\x81\xCE\x0B\xF6\x17\xD8\x90\xDF"},
	{off: 16, magic: "\x78\xE5\x8C\x8C\x3D\x8A\x1C\x4F\x99\x35\x89\x61\x85\xC3\x2D\xD3"},
	{off: 64, magic: "\x7F\x10\xDA\xBE"},
	{off: 0, magic: "conectix\x00\x00\x00"},
	{off: 0, magic: "vhdxfile"},
	{off: 0, magic: "KDMV"},
	{off: 0, magic: "xar!\x00"},
	{off: 0, magic: "BZh"},
	{off: 0, magic: "\x1F\x8B\x08"},
	{off: 257, magic: "ustar"},
	{off: 0, magic: "MSWIM\x00\x00\x00"},
	{off: 0, magic: "\xFD7zXZ\x00"},
	{off: 0, magic: "PK\x03\x04"}, {off: 0, magic: "PK\x05\x06"}, {off: 0, magic: "PK\x06\x06"},
	{off: 0, magic: "\x28\xB5\x2F\xFD"},
}

// szHasMFT reports whether the master file table of the NTFS volume b starts
// with a record.
func szHasMFT(b []byte) bool {
	const magic = "FILE"
	if len(b) < szSector {
		return false
	}
	cluster := uint64(binary.LittleEndian.Uint16(b[11:])) * uint64(b[13])
	hi, at := bits.Mul64(cluster, binary.LittleEndian.Uint64(b[48:]))
	return hi == 0 && at < uint64(len(b)) && strings.HasPrefix(string(b[at:min(at+4, uint64(len(b)))]), magic)
}

// szHasGPT reports whether b is a disk with a valid EFI GPT.
func szHasGPT(b []byte) bool {
	if _, ok := efiGPTSize(b); !ok {
		return false
	}
	_, ok := gptParts(b)
	return ok
}

// szHasFAT reports whether the first entry of the FAT of the volume b holds
// the type of the medium, as each valid FAT does.
func szHasFAT(b []byte) bool {
	at := int(binary.LittleEndian.Uint16(b[11:])) * int(binary.LittleEndian.Uint16(b[14:]))
	return at+1 < len(b) && b[at] == b[21] && b[at+1]&0x0F == 0x0F
}

// szOpens reports whether 7z can open the partition b as an archive. It
// finds more than 7z opens, because it does not read the format: 7z rejects
// a signature with no valid data after it. The walker cannot tell what 7z
// then writes, and gives no file in place of a wrong one.
func szOpens(b []byte) bool {
	// 7z looks for a signature in the first 8 MiB.
	const window = 1<<23 + 1<<10
	head := b[:min(len(b), window)]
	for _, m := range szMagics {
		for at := 0; at+m.off < len(head); at++ {
			i := bytes.Index(head[at+m.off:], []byte(m.magic))
			if i < 0 {
				break
			}
			if at += i; m.check == nil || m.check(b[at:]) {
				return true
			}
		}
	}
	// These signatures are short, so they count only at their place in a
	// stream that starts with the partition.
	at := func(off int, m string) bool { return len(b) >= off+len(m) && string(b[off:off+len(m)]) == m }
	switch {
	case at(0, "\x1F\x9D"), at(0, "ER"), at(0, "\x60\xEA"), at(0, "\xC7\x71"), at(0, "\x71\xC7"),
		at(0, "CWS"), at(0, "FWS"), at(0, "ZWS"),
		at(1024, "BD"), at(1024, "H+\x00\x04"), at(1024, "HX\x00\x05"), at(1080, "\x53\xEF"):
		return true
	case !at(510, "\x55\xAA"):
		return false
	}
	if szBootExt(b) == "fat" && szHasFAT(b) {
		return true
	}
	parts, ok := mbrParts(b)
	return ok && len(parts) > 0
}

// szUTF16 is the name in the 16-bit units of b, up to a unit of 0. Half of a
// pair becomes the three bytes that UTF-8 would give its value, as 7z writes
// it on a system that holds names as bytes.
func szUTF16(b []byte) string {
	var s []byte
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(binary.LittleEndian.Uint16(b[i:]))
		if r == 0 {
			break
		}
		if utf16.IsSurrogate(r) {
			if i+3 < len(b) {
				if d := utf16.DecodeRune(r, rune(binary.LittleEndian.Uint16(b[i+2:]))); d != utf8.RuneError {
					s = utf8.AppendRune(s, d)
					i += 2
					continue
				}
			}
			s = append(s, 0xE0|byte(r>>12), 0x80|byte(r>>6)&0x3F, 0x80|byte(r)&0x3F)
			continue
		}
		s = utf8.AppendRune(s, r)
	}
	return string(s)
}

// szPath cleans the path of an item as 7z does: it drops the empty parts, and
// the parts "." and "..".
func szPath(name string) string {
	parts := strings.Split(name, "/")
	kept := parts[:0]
	for _, p := range parts {
		if p != "" && p != "." && p != ".." {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "/")
}

// szCreate writes the file name with the content data, and makes its folder.
// It is false when out refuses the file.
func szCreate(out *walk.Output, name string, data []byte) bool {
	name = szPath(name)
	if i := strings.LastIndexByte(name, '/'); i > 0 && !out.CreateDirectory(name[:i]) {
		return false
	}
	return out.CreateFile(name, data)
}
