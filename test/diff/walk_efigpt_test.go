package diff

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
	"github.com/xo/magic/walk"
)

// gptPart is a partition of a disk that TestWalkEFIGPT writes.
type gptPart struct {
	typ         string // the GUID, as text
	first, last uint64
	name        []uint16
	boot        []byte // what the partition starts with
}

// gptDisk is a disk that TestWalkEFIGPT writes.
type gptDisk struct {
	mbr        []byte // the first sector, or nil for a protective MBR
	sectors    int
	parts      []gptPart
	count      int // the entries of the table, or 0 for 128
	entry      int // the bytes of an entry, or 0 for 128
	header     int // the bytes of the header, or 0 for 92
	own, table uint64
	backup     bool
	seed       uint64
}

// The types of the partitions.
const (
	gptEFI      = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
	gptLinux    = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
	gptReserved = "E3C9E316-0B5C-4DB8-817D-F92DF00215AE"
	gptBasic    = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
	gptRecovery = "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC"
	gptUFS      = "516E7CB6-6ECF-11D6-8FF8-00022D09712B"
	gptHFS      = "48465300-0000-11AA-AA11-00306543ECAC"
	gptAPFS     = "7C3457EF-0000-11AA-AA11-00306543ECAC"
	gptNone     = "00000000-0000-0000-0000-000000000000"
)

// TestWalkEFIGPT writes disks with an EFI GPT, with each type, name, table
// and header that changes what 7z does, and compares the partitions of the
// walker with what binwalk-ng writes, which runs 7z. It skips without 7z.
func TestWalkEFIGPT(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	const random = 600
	bw := oracle.OpenBinwalk(t)
	boot := gptPart{typ: gptEFI, first: 40, last: 49, name: utf16.Encode([]rune("boot"))}
	root := gptPart{typ: gptLinux, first: 50, last: 59, name: utf16.Encode([]rune("root fs"))}
	with := func(f func(d *gptDisk)) *gptDisk {
		d := &gptDisk{sectors: 64, parts: []gptPart{boot, root}, own: 1, table: 2}
		f(d)
		return d
	}
	disks := map[string]*gptDisk{
		"plain":            with(func(*gptDisk) {}),
		"backup":           with(func(d *gptDisk) { d.backup = true; d.sectors = 120 }),
		"cut":              with(func(d *gptDisk) { d.sectors = 55 }),
		"one":              with(func(d *gptDisk) { d.parts = d.parts[:1] }),
		"past the end":     with(func(d *gptDisk) { d.parts[1].first, d.parts[1].last = 100, 120 }),
		"empty":            with(func(d *gptDisk) { d.parts[0].last = 39 }),
		"largest block":    with(func(d *gptDisk) { d.parts[1].last = 1<<54 - 1 }),
		"past the largest": with(func(d *gptDisk) { d.parts[1].last = 1 << 54 }),
		"own block 2":      with(func(d *gptDisk) { d.own = 2 }),
		"table at 1":       with(func(d *gptDisk) { d.table = 1; d.count = 4 }),
		"entry of 120":     with(func(d *gptDisk) { d.entry = 120 }),
		"entry of 4096":    with(func(d *gptDisk) { d.entry, d.count, d.sectors = 4096, 4, 64 }),
		"entry of 4097":    with(func(d *gptDisk) { d.entry, d.count, d.sectors = 4097, 4, 64 }),
		"small": with(func(d *gptDisk) {
			d.count, d.sectors, d.parts = 4, 15, []gptPart{{typ: gptLinux, first: 4, last: 9}, {typ: gptLinux, first: 10, last: 13}}
		}),
		"small enough": with(func(d *gptDisk) {
			d.count, d.sectors, d.parts = 4, 17, []gptPart{{typ: gptLinux, first: 4, last: 9}, {typ: gptLinux, first: 10, last: 16}}
		}),
		"hole":             with(func(d *gptDisk) { d.parts = slices.Insert(d.parts, 1, gptPart{typ: gptNone, first: 9}) }),
		"overlap":          with(func(d *gptDisk) { d.parts[1].first = 0 }),
		"many entries":     with(func(d *gptDisk) { d.count, d.sectors, d.parts[0].last = 1<<16, 17000, 16999 }),
		"too many entries": with(func(d *gptDisk) { d.count, d.sectors, d.parts[0].last = 1<<16+1, 17000, 16999 }),
		"mbr": with(func(d *gptDisk) {
			d.own, d.mbr = 2, gptMBR([4]uint32{0x83, 10, 10}, [4]uint32{0x07, 20, 5}, [4]uint32{0x0C, 30, 5})
		}),
		"mbr of the disk": with(func(d *gptDisk) { d.own, d.mbr = 2, gptMBR([4]uint32{0xEE, 1, 63}) }),
		"mbr order":       with(func(d *gptDisk) { d.own, d.mbr = 2, gptMBR([4]uint32{0x83, 20, 5}, [4]uint32{0x83, 10, 5}) }),
	}
	rng := rand.New(rand.NewPCG(0x677074, 0x77616c6b))
	for i := range random {
		disks[fmt.Sprintf("random %d", i)] = randomGPT(rng)
	}

	var inputs []corpus.Input
	for _, name := range sortedNames(disks) {
		b := disks[name].bytes()
		inputs = append(inputs, corpus.Input{Name: name, Data: b})
		if rng.IntN(4) == 0 {
			pad := make([]byte, rng.IntN(2000))
			for i := range pad {
				pad[i] = byte(rng.IntN(255))
			}
			inputs = append(inputs, corpus.Input{Name: name + " and more", Data: slices.Concat(pad, b, pad)})
		}
	}
	dir := t.TempDir()
	differ, written := 0, 0
	for i, in := range inputs {
		written += extracted(in.Data, "efigpt")
		if msg := extractCompare(bw, dir, i, in, []string{"efigpt"}); msg != "" {
			if differ++; differ <= 20 {
				t.Error(msg)
			}
		}
	}
	t.Logf("%d disks, %d extracted, %d differ", len(inputs), written, differ)
}

// extracted returns how many matches of format in b the walker extracts.
func extracted(b []byte, format string) int {
	n := 0
	for e, err := range walk.WalkBytes(context.Background(), b, walk.WithFormats(format)) {
		if err != nil {
			break
		}
		for _, err := range e.Members(context.Background()) {
			if err == nil {
				n++
			}
			break //nolint:staticcheck // the first member tells
		}
	}
	return n
}

// sortedNames returns the names of m, sorted.
func sortedNames[T any](m map[string]T) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// randomGPT makes a disk of 1 to 12 partitions of random places, types and
// names. One field or none is unusual.
func randomGPT(rng *rand.Rand) *gptDisk {
	d := &gptDisk{sectors: 60 + rng.IntN(300), own: 1, table: 2, seed: rng.Uint64()}
	if rng.IntN(3) > 0 {
		d.count = 12 + rng.IntN(100)
	}
	types := []string{gptEFI, gptLinux, gptReserved, gptBasic, gptBasic, gptRecovery, gptUFS, gptHFS, gptAPFS}
	units := utf16.Encode([]rune("aB. /\\:*é日😀\t\x01\x7f-~$"))
	for range 1 + rng.IntN(12)*rng.IntN(2) {
		p := gptPart{typ: types[rng.IntN(len(types))], first: 34 + uint64(rng.IntN(d.sectors-34))}
		p.last = p.first + uint64(rng.IntN(40))
		for range rng.IntN(8) {
			p.name = append(p.name, units[rng.IntN(len(units))])
		}
		if rng.IntN(20) == 0 {
			p.name = append(p.name, 0xD800+uint16(rng.IntN(0x800)))
		}
		if rng.IntN(2) == 0 {
			p.boot = randomBoot(rng)
		}
		d.parts = append(d.parts, p)
	}
	p := &d.parts[rng.IntN(len(d.parts))]
	switch rng.IntN(12) {
	case 0:
		p.last = p.first - 1
	case 1:
		p.last = p.first - min(p.first, uint64(rng.IntN(50)))
	case 2:
		p.typ, p.last = gptNone, 0
	case 3:
		d.entry = 128 + rng.IntN(200)
	case 4:
		d.entry = 60 + rng.IntN(70)
	case 5:
		d.header = 92 + rng.IntN(421)
	case 6:
		d.own = uint64(rng.IntN(4))
	case 7:
		d.table = uint64(rng.IntN(30))
	case 8:
		d.backup = true
	}
	if rng.IntN(3) == 0 {
		es := make([][4]uint32, 0, 4)
		next := uint32(1)
		for range 1 + rng.IntN(4) {
			e := [4]uint32{uint32(rng.IntN(256)), next + uint32(rng.IntN(10)), 1 + uint32(rng.IntN(60)), 0}
			// An extended partition holds a chain that the walker does not
			// read.
			if e[0] == 0x05 || e[0] == 0x0F {
				e[0] = 0x83
			}
			if rng.IntN(10) == 0 {
				e[rng.IntN(4)] = uint32(rng.IntN(5))
			}
			next = e[1] + e[2]
			es = append(es, e)
		}
		d.mbr = gptMBR(es...)
		if rng.IntN(2) == 0 {
			d.own = 2
		}
	}
	return d
}

// gptMBR makes an MBR with the entries of es: the type, the first sector, the
// count of sectors and the status.
func gptMBR(es ...[4]uint32) []byte {
	b := make([]byte, 512)
	for i, e := range es {
		p := b[446+16*i:]
		p[0], p[4] = byte(e[3]), byte(e[0])
		copy(p[1:], "\x00\x02\x00")
		copy(p[5:], "\xFE\xFF\xFF")
		binary.LittleEndian.PutUint32(p[8:], e[1])
		binary.LittleEndian.PutUint32(p[12:], e[2])
	}
	b[510], b[511] = 0x55, 0xAA
	return b
}

// randomBoot makes the first sector of FAT, NTFS or exFAT, and changes some
// fields of it.
func randomBoot(rng *rand.Rand) []byte {
	b := make([]byte, 512)
	b[510], b[511] = 0x55, 0xAA
	switch rng.IntN(4) {
	case 0:
		copy(b, "\xEB\x52\x90NTFS    \x00\x02\x08")
	case 1:
		copy(b, "\xEB\x76\x90EXFAT   ")
	case 2:
		copy(b, "\xEB\x3C\x90mkfs.fat\x00\x02\x04\x01\x00\x02\x00\x02\x00\x08\xF8\x02\x00")
		b[38] = 0x29
	default:
		copy(b, "\xEB\x58\x90mkfs.fat\x00\x02\x01\x20\x00\x02\x00\x00\x00\x00\xF8\x00\x00\x20\x00\x08\x00\x00\x00\x00\x00\x00\x40\x01\x00\x76\x02")
		b[44] = 2
	}
	for range rng.IntN(3) {
		b[rng.IntN(64)] = byte(rng.Uint32() >> rng.IntN(9))
	}
	return b
}

// bytes writes the disk. The sectors that hold nothing are random.
func (d *gptDisk) bytes() []byte {
	const sector = 512
	rng := rand.New(rand.NewPCG(d.seed, 0x6469736b))
	b := make([]byte, d.sectors*sector)
	for i := range b {
		b[i] = byte(rng.IntN(255))
	}
	copy(b, d.mbr)
	if d.mbr == nil {
		copy(b, gptMBR([4]uint32{0xEE, 1, 0xFFFFFFFF}))
	}
	count, entry := max(d.count, len(d.parts)), max(d.entry, 0)
	if d.count == 0 {
		count = 128
	}
	if entry == 0 {
		entry = 128
	}
	table := make([]byte, count*entry)
	for i, p := range d.parts {
		e := make([]byte, 128)
		copy(e, gptGUID(p.typ))
		for j := 16; j < 32; j++ {
			e[j] = byte(rng.Uint32())
		}
		binary.LittleEndian.PutUint64(e[32:], p.first)
		binary.LittleEndian.PutUint64(e[40:], p.last)
		for j, u := range p.name {
			binary.LittleEndian.PutUint16(e[56+2*j:], u)
		}
		copy(table[i*entry:(i+1)*entry], e)
	}
	last := uint64(d.sectors - 1)
	size := max(d.header, 92)
	header := func(own, other, at uint64) []byte {
		h := make([]byte, sector)
		copy(h, "EFI PART\x00\x00\x01\x00")
		binary.LittleEndian.PutUint32(h[12:], uint32(size))
		binary.LittleEndian.PutUint64(h[24:], own)
		binary.LittleEndian.PutUint64(h[32:], other)
		binary.LittleEndian.PutUint64(h[40:], 34)
		binary.LittleEndian.PutUint64(h[48:], last-33)
		binary.LittleEndian.PutUint64(h[72:], at)
		binary.LittleEndian.PutUint32(h[80:], uint32(count))
		binary.LittleEndian.PutUint32(h[84:], uint32(entry))
		binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(table))
		binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h[:size]))
		return h
	}
	put := func(at uint64, data []byte) {
		if off := int(at) * sector; off < len(b) {
			copy(b[off:], data)
		}
	}
	put(d.table, table)
	for _, p := range d.parts {
		if p.boot != nil {
			put(min(p.first, uint64(d.sectors)), p.boot)
		}
	}
	put(1, header(d.own, last, d.table))
	if d.backup {
		at := last - uint64((len(table)+sector-1)/sector)
		put(at, table)
		put(last, header(last, 1, at))
	}
	return b
}

// gptGUID gives the 16 bytes of a GUID on a disk: the first three parts are
// in little-endian order.
func gptGUID(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return make([]byte, 16)
	}
	slices.Reverse(b[:4])
	slices.Reverse(b[4:6])
	slices.Reverse(b[6:8])
	return b
}
