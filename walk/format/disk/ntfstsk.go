//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2024 devttys0 and the contributors of binwalk-ng. Under the MIT license, in LICENSE.
//
// This file translates the extractor of src/formats/ntfs.rs of binwalk-ng,
// src/extractors/tsk.rs. binwalk-ng extracts NTFS with tsk_recover of The
// Sleuth Kit, and extractNTFS writes the files that tsk_recover 4.15.0 writes.
// The reader is written from public descriptions of NTFS and from the output
// of tsk_recover for sound and damaged images, not from the source of The
// Sleuth Kit.

package disk

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/bits"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/xo/magic/walk"
)

// extractNTFS is the extractor of "ntfs": tsk_recover on the image that the
// match carves.
func extractNTFS(data []byte, off int, out *walk.Output) walk.Extraction {
	m, err := parseNTFS(data, off)
	if err != nil {
		return walk.Extraction{}
	}
	if out == nil {
		return walk.Extraction{OK: true}
	}
	fs, ok := openNTFS(data[off : off+m.Size])
	if !ok || !recoverTSK(fs, out) || fs.work < 0 {
		return walk.Extraction{}
	}
	return walk.Extraction{OK: true}
}

// The types of the attributes of a file.
const (
	ntfsAttrStd     = 0x10
	ntfsAttrList    = 0x20
	ntfsAttrName    = 0x30
	ntfsAttrVersion = 0x70
	ntfsAttrData    = 0x80
	ntfsAttrRoot    = 0x90
	ntfsAttrAlloc   = 0xA0
	ntfsAttrEnd     = 0xFFFFFFFF
)

// The addresses of the root folder and of $Boot.
const (
	ntfsRootAddr = 5
	ntfsBootAddr = 7
)

// ntfsMaxIndex is the most bytes that the reader takes for an index.
const ntfsMaxIndex = 64 << 20

// ntfsMaxUnit is the most bytes that the reader takes for a compressed unit.
// Windows has units of 64 KiB.
const ntfsMaxUnit = 64 << 20

// The work on the records of an image is ntfsMinWork bytes, and ntfsWork bytes
// for each byte of the image. An image that is not hostile needs about 4.
const (
	ntfsMinWork = 256 << 20
	ntfsWork    = 64
)

// ntfsMaxList is the most bytes of a list of attributes, as in Windows.
const ntfsMaxList = 256 << 10

// ntfsFS is an NTFS file system.
type ntfsFS struct {
	img      []byte
	cluster  int
	record   int // the size of a record of the MFT
	index    int // the size of a record of an index
	clusters uint64
	mft      []byte                // the table of files
	whole    bool                  // mft has all records
	work     int64                 // the bytes of work that are left
	links    map[uint64][]ntfsLink // the names of the files, by folder
}

// ntfsRun is a part of an attribute in clusters. The clusters of a sparse
// run hold no data.
type ntfsRun struct {
	start, count uint64
	sparse       bool
	filler       bool // a hole before the first cluster of an attribute
}

// ntfsAttr is an attribute of a file.
type ntfsAttr struct {
	typ      uint32
	name     string
	badName  bool   // the name does not fit, and name is empty
	resident []byte // the content of a resident attribute
	runs     []ntfsRun
	vcn      uint64 // the place of the first run in the attribute, in clusters
	end      uint64 // the end of the last run in the attribute
	alloc    int64
	size     int64
	initSize int64
	unit     int // the clusters of a unit of a compressed attribute, or 0
}

// ntfsSize is the size of a record, from its byte in the boot sector: a count
// of clusters of unit bytes, or a power of 2 when it is negative.
func ntfsSize(v byte, unit int) int {
	if s := int8(v); s < 0 {
		if s < -20 {
			return 0
		}
		return 1 << -s
	}
	return int(v) * unit
}

// openNTFS opens the image. It is false when The Sleuth Kit does not open it,
// or cannot open the root folder.
func openNTFS(img []byte) (*ntfsFS, bool) {
	le := binary.LittleEndian
	if len(img) < 512 {
		return nil, false
	}
	sector := int(le.Uint16(img[11:]))
	per := int(img[13])
	fs := &ntfsFS{img: img, cluster: sector * per, work: ntfsMinWork + ntfsWork*int64(len(img))}
	if fs.cluster == 0 || per&(per-1) != 0 || img[510] != 0x55 || img[511] != 0xAA {
		return nil, false
	}
	fs.record = ntfsSize(img[64], fs.cluster)
	fs.index = ntfsSize(img[68], fs.cluster)
	fs.clusters = le.Uint64(img[40:]) / uint64(per)
	at := le.Uint64(img[48:])
	if fs.record < 512 || fs.index < 512 || at >= uint64(len(img)/fs.cluster) {
		return nil, false
	}
	off := int(at) * fs.cluster
	if off+fs.record > len(img) {
		return nil, false
	}
	fs.mft = img[off : off+fs.record]
	if !fs.openMFT() || !fs.sane() {
		return nil, false
	}
	return fs, fs.readLinks() && fs.work >= 0
}

// openMFT reads the table of files, whose first record is in fs.mft. The first
// parts of the table can hold the records that name the next ones.
func (fs *ntfsFS) openMFT() bool {
	for runs := 0; ; {
		f := fs.file(0)
		if f == nil || f.corrupt {
			return false
		}
		a := f.find(ntfsAttrData, "")
		if a == nil || a.resident != nil || a.alloc != 0 && a.size > a.alloc {
			return false
		}
		if len(a.runs) <= runs {
			// The Sleuth Kit fails when a part of the table is not there.
			return runs > 0 && !f.lost && fs.whole
		}
		runs = len(a.runs)
		if !fs.loadMFT(a) {
			return false
		}
	}
}

// loadMFT reads the records of the runs of a into fs.mft.
func (fs *ntfsFS) loadMFT(a *ntfsAttr) bool {
	size := a.size
	if size == 0 {
		size = a.alloc
	}
	if size < 0 || size > int64(len(fs.img)) {
		return false
	}
	var b []byte
	for _, r := range a.runs {
		if r.sparse || r.filler {
			return false
		}
		for i := range r.count {
			if int64(len(b)) >= size {
				break
			}
			c := fs.at(r.start + i)
			if c == nil || !fs.spend(len(c)) {
				return false
			}
			b = append(b, c...)
		}
	}
	n := int(size / int64(fs.record) * int64(fs.record))
	fs.whole = len(b) >= n
	fs.mft = b[:min(n, len(b)/fs.record*fs.record)]
	return len(fs.mft) > 0
}

// spend counts n bytes of work. It is false when a hostile image has made the
// reader do more work than its limit. Then nothing can be read.
func (fs *ntfsFS) spend(n int) bool {
	fs.work -= int64(n)
	return fs.work >= 0
}

// sane reports whether The Sleuth Kit opens the file system: $Volume has a
// version that it knows, and $Bitmap has data.
func (fs *ntfsFS) sane() bool {
	volume := fs.file(3)
	if volume == nil || volume.corrupt {
		return false
	}
	v := volume.first(ntfsAttrVersion)
	if v == nil || len(v.resident) < 9 {
		return false
	}
	minor := byte(0)
	if len(v.resident) > 9 {
		minor = v.resident[9]
	}
	switch [2]byte{v.resident[8], minor} {
	case [2]byte{1, 2}, [2]byte{3, 0}, [2]byte{3, 1}:
		return fs.hasBitmap()
	}
	return false
}

// hasBitmap finds the data of $Bitmap. The Sleuth Kit looks only at the sizes
// of the attributes before it, and at its first run.
func (fs *ntfsFS) hasBitmap() bool {
	le := binary.LittleEndian
	b := fs.recordAt(6)
	if b == nil {
		return false
	}
	for off := int(le.Uint16(b[20:])); off+34 <= len(b); {
		typ, n := le.Uint32(b[off:]), int(le.Uint32(b[off+4:]))
		if typ == ntfsAttrEnd || n == 0 || n > len(b)-off {
			return false
		}
		if typ == ntfsAttrData {
			at := int(le.Uint16(b[off+32:]))
			runs, ok := fs.runList(b[min(off+at, len(b)):], n-at, false)
			return ok && len(runs) > 0 && !runs[0].sparse
		}
		off += n
	}
	return false
}

// at is a cluster of the image, or nil.
func (fs *ntfsFS) at(n uint64) []byte {
	cl := uint64(fs.cluster)
	if n >= fs.clusters || n >= uint64(len(fs.img))/cl {
		return nil
	}
	return fs.img[n*cl:][:cl]
}

// ntfsFixup copies a record and puts back the last 2 bytes of each sector. It
// is false when the sectors do not have the mark of the record.
func ntfsFixup(rec []byte) ([]byte, bool) {
	le := binary.LittleEndian
	off, n := int(le.Uint16(rec[4:])), int(le.Uint16(rec[6:]))
	if n < 1 || off+n*2 > len(rec) || (n-1)*512 > len(rec) {
		return nil, false
	}
	b := bytes.Clone(rec)
	for i := 1; i < n; i++ {
		tail := b[i*512-2 : i*512]
		if !bytes.Equal(tail, rec[off:off+2]) {
			return nil, false
		}
		copy(tail, rec[off+i*2:off+i*2+2])
	}
	return b, true
}

// ntfsFile is a file: its flags and its attributes.
type ntfsFile struct {
	alloc, isDir bool
	corrupt      bool // an attribute is damaged, which stops the reading
	lists        int  // the lists of attributes in the record
	lost         bool // a record of the list of attributes cannot be read
	seq          uint16
	attrs        []*ntfsAttr
}

// find is the first attribute of a type with a name.
func (f *ntfsFile) find(typ uint32, name string) *ntfsAttr {
	for _, a := range f.attrs {
		if a.typ == typ && a.name == name {
			return a
		}
	}
	return nil
}

// first is the first attribute of a type.
func (f *ntfsFile) first(typ uint32) *ntfsAttr {
	for _, a := range f.attrs {
		if a.typ == typ {
			return a
		}
	}
	return nil
}

// recordAt reads a record of the MFT.
func (fs *ntfsFS) recordAt(n uint64) []byte {
	if n >= uint64(len(fs.mft)/fs.record) || !fs.spend(fs.record) {
		return nil
	}
	b, ok := ntfsFixup(fs.mft[int(n)*fs.record:][:fs.record])
	if !ok {
		return nil
	}
	return b
}

// file reads a file, with the records that its list of attributes names.
func (fs *ntfsFS) file(n uint64) *ntfsFile {
	b := fs.recordAt(n)
	if b == nil {
		return nil
	}
	le := binary.LittleEndian
	flags := le.Uint16(b[22:])
	f := &ntfsFile{alloc: flags&1 != 0, isDir: flags&2 != 0, seq: le.Uint16(b[16:])}
	f.attrs, f.corrupt = fs.attrs(b, n == ntfsBootAddr)
	for _, a := range f.attrs {
		if a.typ == ntfsAttrList {
			f.lists++
		}
	}
	if f.lists == 1 && !f.corrupt {
		fs.readList(f, n, f.first(ntfsAttrList))
	}
	return f
}

// ntfsKey tells the attributes of a file apart.
type ntfsKey struct {
	typ  uint32
	name string
}

// readList adds the attributes that are in other records to f, whose address
// is n. It skips a record that cannot be read, and stops at one that is not of
// f.
func (fs *ntfsFS) readList(f *ntfsFile, n uint64, list *ntfsAttr) {
	const addr = 1<<48 - 1
	le := binary.LittleEndian
	var l []byte
	fs.read(list, min(list.size, ntfsMaxList), func(p []byte) bool { l = append(l, p...); return true })
	if !fs.spend(len(l)) {
		return
	}
	// The attributes of f that can get a part, and the first entry of each key.
	parts, inFile := map[ntfsKey]*ntfsAttr{}, map[ntfsKey]bool{}
	var order []uint64
	seen := map[uint64]bool{n: true}
	for len(l) >= 26 {
		size, name := int(le.Uint16(l[4:])), int(l[7])
		if end := name + 2*int(l[6]); size < 26 || size > len(l) || l[6] > 0 && end > len(l) {
			break
		}
		k := ntfsKey{typ: le.Uint32(l)}
		if l[6] > 0 {
			k.name = ntfsText(l[name : name+2*int(l[6])])
		}
		at := le.Uint64(l[16:]) & addr
		if _, ok := inFile[k]; !ok {
			inFile[k] = at == n
		}
		if !seen[at] {
			seen[at] = true
			order = append(order, at)
		}
		l = l[size:]
	}
	// The own attributes of f only get a part when the first entry for them
	// names f.
	for _, a := range f.attrs {
		k := ntfsKey{a.typ, a.name}
		if a.resident == nil && inFile[k] && parts[k] == nil {
			parts[k] = a
		}
	}
	for _, at := range order {
		b := fs.recordAt(at)
		if b == nil {
			f.lost = true
			continue
		}
		if le.Uint64(b[32:])&addr != n {
			f.corrupt = true
			return
		}
		attrs, _ := fs.attrs(b, false)
		for _, a := range attrs {
			if a.badName {
				continue
			}
			k := ntfsKey{a.typ, a.name}
			if a.resident == nil && parts[k] != nil {
				parts[k].extend(a)
				continue
			}
			if a.vcn > 0 {
				// Only the first part has the sizes.
				a.size = ntfsMul(a.end, int64(fs.cluster))
				a.alloc = a.size
			}
			if a.resident == nil {
				parts[k] = a
			}
			f.attrs = append(f.attrs, a)
		}
	}
}

// extend adds the runs of a part of an attribute, after the runs of a or in a
// filler. A part that starts at a run that is there is lost.
func (a *ntfsAttr) extend(part *ntfsAttr) {
	runs := part.runs
	if part.vcn > 0 {
		runs = runs[1:]
	}
	if part.vcn >= a.end {
		if gap := part.vcn - a.end; gap > 0 {
			a.runs = append(a.runs, ntfsRun{count: gap, filler: true})
		}
		a.runs = append(a.runs, runs...)
		a.end = part.end
		return
	}
	at := uint64(0)
	for i, r := range a.runs {
		if part.vcn < at+r.count {
			if !r.filler || part.end > at+r.count {
				return
			}
			in := []ntfsRun{{count: part.vcn - at, filler: true}}
			in = append(append(in, runs...), ntfsRun{count: at + r.count - part.end, filler: true})
			a.runs = slices.Replace(a.runs, i, i+1, in...)
			return
		}
		at += r.count
	}
}

// attrs reads the attributes of a record, up to the first damaged one.
// The second result reports one that The Sleuth Kit calls corrupt.
func (fs *ntfsFS) attrs(b []byte, boot bool) ([]*ntfsAttr, bool) {
	le := binary.LittleEndian
	var out []*ntfsAttr
	for off := int(le.Uint16(b[20:])); off+24 <= len(b); {
		typ, n := le.Uint32(b[off:]), int(le.Uint32(b[off+4:]))
		if typ == ntfsAttrEnd || typ == 0 && out == nil || n == 0 || n > len(b)-off {
			break
		}
		a, corrupt := fs.attr(b[off:], typ, n, boot)
		if a != nil {
			out = append(out, a)
		}
		if a == nil || corrupt {
			return out, corrupt
		}
		off += n
	}
	return out, false
}

// attr reads the attribute of n bytes at the start of b, which is the rest of
// the record. It returns nil for a damaged one, and whether it is corrupt. An
// attribute with a size over its allocated size is corrupt, but it is there.
func (fs *ntfsFS) attr(b []byte, typ uint32, n int, boot bool) (*ntfsAttr, bool) {
	le := binary.LittleEndian
	a := &ntfsAttr{typ: typ}
	nameLen, nameOff := int(b[9])*2, int(le.Uint16(b[10:]))
	if nameOff > n {
		return nil, false
	}
	if nameLen > 0 {
		if nameOff+nameLen < n {
			a.name = ntfsText(b[nameOff : nameOff+nameLen])
		} else {
			a.badName = true
		}
	}
	if b[8] == 0 {
		size, at := int(le.Uint32(b[16:])), int(le.Uint16(b[20:]))
		if size > len(b)-at {
			return nil, true
		}
		a.resident = b[at : at+size]
		a.size = int64(size)
		switch typ {
		case ntfsAttrStd:
			if at < 16 || at+48 > n {
				return nil, true
			}
		case ntfsAttrName:
			if at < 16 || at+66 > n || at+66+2*int(b[at+64]) > n {
				return nil, true
			}
			a.resident = b[at : at+66+2*int(b[at+64])]
		}
		return a, false
	}
	if len(b) < 64 {
		return nil, false
	}
	at := int(le.Uint16(b[32:]))
	if at < 48 || at >= n {
		return nil, false
	}
	if u := le.Uint16(b[34:]); u > 16 {
		return nil, true
	} else if le.Uint16(b[12:])&1 != 0 && u > 0 {
		a.unit = 1 << u
	}
	a.vcn = min(le.Uint64(b[16:]), 1<<62)
	a.alloc = int64(le.Uint64(b[40:]))
	a.size = int64(le.Uint64(b[48:]))
	a.initSize = int64(le.Uint64(b[56:]))
	var ok bool
	if a.runs, ok = fs.runList(b[at:], n-at, boot); !ok {
		return nil, true
	}
	a.end = a.vcn
	for _, r := range a.runs {
		a.end += r.count
	}
	if a.vcn > 0 {
		a.runs = slices.Insert(a.runs, 0, ntfsRun{count: a.vcn, filler: true})
	}
	return a, a.alloc != 0 && a.size > a.alloc
}

// ntfsText is the UTF-8 text of a name, up to a NUL. A DEL and a surrogate
// without its pair give "^", and the unit after a high surrogate is lost.
func ntfsText(b []byte) string {
	var out []byte
	for ; len(b) >= 2; b = b[2:] {
		r := rune(binary.LittleEndian.Uint16(b))
		switch {
		case r == 0:
			return string(out)
		case r >= 0xD800 && r < 0xDC00 && len(b) >= 4:
			b = b[2:]
			if r = utf16.DecodeRune(r, rune(binary.LittleEndian.Uint16(b))); r == utf8.RuneError {
				r = '^'
			}
		case utf16.IsSurrogate(r), r == 0x7F:
			r = '^'
		}
		out = utf8.AppendRune(out, r)
	}
	return string(out)
}

// ntfsLink is a name of a file, from its record.
type ntfsLink struct {
	seq  uint16 // the sequence number of the folder
	name tskName
}

// readLinks reads the names of all files from their records. The Sleuth Kit
// uses them to find files that the index of a folder does not have. It is
// false when The Sleuth Kit stops at a record.
func (fs *ntfsFS) readLinks() bool {
	le := binary.LittleEndian
	fs.links = map[uint64][]ntfsLink{}
	for n := range uint64(len(fs.mft) / fs.record) {
		b := fs.recordAt(n)
		if b == nil {
			continue
		}
		if le.Uint64(b[32:])&(1<<48-1) != 0 {
			continue
		}
		if int(le.Uint16(b[20:])) > len(b) {
			return false
		}
		flags := le.Uint16(b[22:])
		if flags&1 == 0 {
			continue
		}
		t := tskName{typ: tskReg, alloc: true, addr: n}
		if flags&2 != 0 {
			t.typ = tskDir
		}
		f := fs.file(n)
		if f == nil {
			continue
		}
		if f.lists > 1 {
			return false
		}
		if f.corrupt {
			continue
		}
		for _, a := range f.attrs {
			if a.typ != ntfsAttrName || a.resident == nil || len(a.resident) < 66 || a.resident[65] == 2 {
				continue
			}
			t.name = ntfsText(a.resident[66:min(66+2*int(a.resident[64]), len(a.resident))])
			parent := le.Uint64(a.resident)
			addr := parent & (1<<48 - 1)
			fs.links[addr] = append(fs.links[addr], ntfsLink{uint16(parent >> 48), t})
		}
	}
	return true
}

// runList reads the list of runs at the start of b, up to size bytes. The last
// run can end after them. It is false for a damaged list.
func (fs *ntfsFS) runList(b []byte, size int, boot bool) ([]ntfsRun, bool) {
	var out []ntfsRun
	at := uint64(0)
	for end := len(b) - size; len(b) > max(end, 0) && b[0]&0xF != 0; {
		n, m := int(b[0]&0xF), int(b[0]>>4)
		if n > 8 || m > 8 || 1+n+m > len(b) {
			return nil, false
		}
		count := uint64(0)
		for i := range n {
			count |= uint64(b[1+i]) << (8 * i)
		}
		delta := uint64(0)
		for i := range m {
			delta |= uint64(b[1+n+i]) << (8 * i)
		}
		// The Sleuth Kit takes the sign from the last byte of the count when
		// the run is a hole.
		if m < 8 && b[n+m]&0x80 != 0 {
			delta -= 1 << (8 * m)
		}
		b = b[1+n+m:]
		r := ntfsRun{count: count}
		// The first run at -1 is a hole of an old version of NTFS. The data
		// of $Boot is at 0, so it has no hole.
		if delta == 0 && !boot || delta == math.MaxUint64 && len(out) == 0 {
			r.sparse = true
			if count > fs.clusters {
				return nil, false
			}
		} else {
			at += delta
			r.start = at
			if count > fs.clusters+1 || at+count > fs.clusters {
				return nil, false
			}
		}
		out = append(out, r)
	}
	return out, true
}

// read gives the first end bytes of an attribute, up to a cluster that is
// not there. It is false when emit is.
func (fs *ntfsFS) read(a *ntfsAttr, end int64, emit func([]byte) bool) bool {
	if end <= 0 {
		return true
	}
	if a.resident != nil {
		return emit(a.resident[:min(end, int64(len(a.resident)))])
	}
	if a.alloc != 0 && a.size > a.alloc {
		return true
	}
	if a.unit > 0 {
		return fs.readUnits(a, end, emit)
	}
	cl := int64(fs.cluster)
	pos := int64(0)
	zeros := func(n int64) bool {
		for n > 0 && pos < end {
			b := ntfsZeros[:min(n, end-pos, int64(len(ntfsZeros)))]
			n -= int64(len(b))
			pos += int64(len(b))
			if !emit(b) {
				return false
			}
		}
		return true
	}
	for i, r := range a.runs {
		if r.sparse || r.filler {
			if i == 0 && r.sparse && r.count == fs.clusters {
				return true
			}
			if !zeros(ntfsMul(r.count, cl)) {
				return false
			}
			continue
		}
		for i := range r.count {
			if pos >= end {
				return true
			}
			at := r.start + i
			b := fs.at(at)
			if b == nil {
				return true
			}
			b = b[:min(cl, end-pos)]
			if keep := a.initSize - pos; keep < int64(len(b)) {
				if keep > 0 {
					if !emit(b[:keep]) {
						return false
					}
					pos += keep
				}
				if !zeros(int64(len(b)) - max(keep, 0)) {
					return false
				}
				continue
			}
			pos += int64(len(b))
			if !emit(b) {
				return false
			}
		}
	}
	return true
}

// ntfsZeros is the content of holes.
var ntfsZeros [1 << 16]byte

// ntfsLZNT1 decodes a compressed unit of a file to size bytes, as The Sleuth
// Kit does. LZNT1 is in the section "LZNT1 Algorithm Details" of the open
// specification MS-XCA of Microsoft: a list of chunks, each with a header of 2
// bytes and an LZ77 encoding of up to 4096 bytes. The Sleuth Kit differs in
// four ways. A chunk can give more than 4096 bytes. A match can start in an
// earlier chunk. A chunk that goes past the end of src loses its last byte. A
// header that cannot be right ends the data without an error, and then the
// result is shorter than size.
//
// ntfsLZNT1 is false for data that gives no bytes at all: a bad match, or more
// than size bytes.
func ntfsLZNT1(dst, src []byte, size int) ([]byte, bool) {
	le := binary.LittleEndian
	for i := 0; i < len(src); {
		if i+1 == len(src) {
			return dst, true
		}
		h := le.Uint16(src[i:])
		if h == 0 {
			break
		}
		// A chunk of the largest size is not compressed.
		n := int(h&0xFFF) + 3
		if n == 3 {
			return dst, true
		}
		end := i + n
		if end > len(src) {
			end = len(src) - 1
		}
		var chunk []byte
		if i+2 < end {
			chunk = src[i+2 : end]
		}
		i += n
		if h&0x8000 == 0 || n == 4098 {
			dst = append(dst, chunk...)
		} else {
			var ok bool
			if dst, ok = ntfsChunk(dst, chunk, size); !ok {
				return nil, false
			}
		}
		if len(dst) > size {
			return nil, false
		}
	}
	return append(dst, make([]byte, size-len(dst))...), true
}

// ntfsChunk decodes a compressed chunk of ntfsLZNT1.
func ntfsChunk(dst, src []byte, size int) ([]byte, bool) {
	start := len(dst)
	for i := 0; i < len(src); {
		flags := src[i]
		i++
		for k := 0; k < 8 && i < len(src); k++ {
			if flags>>k&1 == 0 {
				dst = append(dst, src[i])
				i++
				continue
			}
			done := len(dst) - start
			if len(src)-i < 2 || done == 0 {
				return nil, false
			}
			v := int(binary.LittleEndian.Uint16(src[i:]))
			i += 2
			// The distance has 4 bits for the first 16 bytes of the chunk,
			// and one more each time that the bytes double.
			lengthBits := 12 - max(0, bits.Len(uint(done-1))-4)
			length, distance := v&(1<<lengthBits-1)+3, v>>lengthBits+1
			if distance > len(dst) || length > size-len(dst) {
				return nil, false
			}
			for range length {
				dst = append(dst, dst[len(dst)-distance])
			}
		}
	}
	return dst, true
}

// ntfsMul is n clusters of cl bytes, or the most bytes that fit.
func ntfsMul(n uint64, cl int64) int64 {
	if n > uint64(math.MaxInt64/cl) {
		return math.MaxInt64
	}
	return int64(n) * cl
}

// readUnits gives the first end bytes of a compressed attribute. A unit that
// ends with a hole is compressed, and its data goes to its first hole. In
// another unit, The Sleuth Kit reads a hole as the first cluster of the image.
func (fs *ntfsFS) readUnits(a *ntfsAttr, end int64, emit func([]byte) bool) bool {
	cl := int64(fs.cluster)
	r := ntfsUnits{fs: fs, end: end, initSize: a.initSize, emit: emit}
	r.size = int64(a.unit) * cl
	if r.size > ntfsMaxUnit {
		return true
	}
	unit := make([]uint64, 0, min(a.unit, 1<<10)) // the clusters, or 0 for a hole
	for _, run := range a.runs {
		if run.filler {
			// The Sleuth Kit counts these bytes, but does not write them.
			r.end -= min(ntfsMul(run.count, cl), r.end-r.done)
			continue
		}
		for i := range run.count {
			if r.done >= end {
				return true
			}
			at := uint64(0)
			if !run.sparse {
				at = run.start + i
			}
			if unit = append(unit, at); len(unit) == a.unit {
				if next, ok := r.unit(unit); !next {
					return ok
				}
				unit = unit[:0]
			}
		}
	}
	_, ok := r.unit(unit)
	return ok
}

// ntfsUnits gives the units of a compressed attribute to emit.
type ntfsUnits struct {
	fs       *ntfsFS
	size     int64 // the bytes of a unit
	end      int64
	done     int64
	initSize int64
	emit     func([]byte) bool
	raw, buf []byte
}

// unit gives a unit. next is false when no unit follows, and ok when emit is.
func (r *ntfsUnits) unit(at []uint64) (next, ok bool) {
	if len(at) == 0 {
		return false, true
	}
	cl := int64(r.fs.cluster)
	if at[len(at)-1] != 0 {
		for _, c := range at {
			b := r.fs.at(c)
			if b == nil {
				return false, true
			}
			if !r.give(b) {
				return false, false
			}
		}
		return true, true
	}
	n := slices.Index(at, 0)
	if n == 0 {
		if slices.ContainsFunc(at, func(c uint64) bool { return c != 0 }) {
			return false, true
		}
		for left := int64(len(at)) * cl; left > 0 && r.done < r.end; {
			b := ntfsZeros[:min(left, int64(len(ntfsZeros)))]
			left -= int64(len(b))
			if !r.give(b) {
				return false, false
			}
		}
		return true, true
	}
	r.raw = r.raw[:0]
	for _, c := range at[:n] {
		b := r.fs.at(c)
		if b == nil {
			return false, true
		}
		r.raw = append(r.raw, b...)
	}
	if r.buf, ok = ntfsLZNT1(r.buf[:0], r.raw, int(r.size)); !ok {
		return false, true
	}
	b := r.buf[:min(int64(len(r.buf))/cl, int64(len(at)))*cl]
	return int64(len(r.buf)) == r.size, r.give(b)
}

// give gives the next bytes to emit, with zeros after the initialized size.
func (r *ntfsUnits) give(b []byte) bool {
	b = b[:min(int64(len(b)), r.end-r.done)]
	if keep := r.initSize - r.done; r.initSize > 0 && keep < int64(len(b)) {
		b = bytes.Clone(b)
		clear(b[max(keep, 0):])
	}
	r.done += int64(len(b))
	return len(b) == 0 || r.emit(b)
}

func (fs *ntfsFS) root() uint64 { return ntfsRootAddr }

func (fs *ntfsFS) meta(addr uint64) *tskMeta {
	f := fs.file(addr)
	if f == nil {
		return nil
	}
	m := &tskMeta{typ: tskReg}
	a := f.find(ntfsAttrData, "")
	if f.isDir {
		// The content of a folder is its index.
		m.typ, a = tskDir, f.first(ntfsAttrRoot)
	}
	if a != nil && a.size != 0 {
		m.size = a.size
		m.read = func(emit func([]byte) bool) bool { return fs.read(a, a.size, emit) }
	}
	return m
}

func (fs *ntfsFS) dir(addr uint64) ([]tskName, bool) {
	le := binary.LittleEndian
	f := fs.file(addr)
	if f == nil || !f.isDir || f.corrupt {
		return nil, false
	}
	root := f.first(ntfsAttrRoot)
	if root == nil || len(root.resident) == 0 {
		return nil, false
	}
	// The Sleuth Kit reads the content in a buffer of a multiple of 1024.
	b := make([]byte, max((len(root.resident)+1023)/1024, 1)*1024)
	copy(b, root.resident)
	if le.Uint32(b) != ntfsAttrName || le.Uint32(b[24:]) > uint32(len(b)-16) {
		return nil, false
	}
	names, ok := fs.entries(nil, addr, b, 16, min(len(b)-16, int(le.Uint32(b[24:]))))
	if !ok {
		return nil, false
	}
	alloc := f.first(ntfsAttrAlloc)
	if alloc == nil && le.Uint32(b[28:])&1 != 0 {
		return nil, false
	}
	if alloc != nil {
		if names, ok = fs.blocks(names, addr, alloc); !ok {
			return nil, false
		}
	}
	if !f.alloc {
		return nil, true
	}
	type key struct {
		addr uint64
		name string
	}
	seen := map[key]bool{}
	for _, n := range names {
		seen[key{n.addr, n.name}] = true
	}
	// One name with the sequence number of the folder is enough for all the
	// names of a file in it.
	in := map[uint64]bool{}
	for _, l := range fs.links[addr] {
		if l.seq == f.seq {
			in[l.name.addr] = true
		}
	}
	for _, l := range fs.links[addr] {
		if k := (key{l.name.addr, l.name.name}); in[l.name.addr] && !seen[k] {
			seen[k] = true
			names = append(names, l.name)
		}
	}
	// tsk_recover does not write the system files.
	return slices.DeleteFunc(names, func(n tskName) bool {
		return n.typ != tskDir && n.addr < 20 && strings.HasPrefix(n.name, "$")
	}), true
}

// blocks reads the names of the records of an index. The Sleuth Kit finds a
// record by its magic at the start of a sector, and the record goes to the
// next one.
func (fs *ntfsFS) blocks(names []tskName, dir uint64, a *ntfsAttr) ([]tskName, bool) {
	if a.resident != nil || a.alloc < 0 || a.alloc != 0 && a.size > a.alloc {
		return nil, false
	}
	size := int(min(a.alloc, ntfsMaxIndex+1))
	filled := int64(0)
	for _, r := range a.runs {
		if !r.filler {
			filled += int64(r.count) * int64(fs.cluster)
		}
	}
	if size > ntfsMaxIndex || filled < a.alloc {
		return nil, false
	}
	raw := *a
	raw.size, raw.initSize = a.alloc, a.alloc
	b := make([]byte, 0, size)
	fs.read(&raw, a.alloc, func(p []byte) bool { b = append(b, p...); return true })
	if len(b) < size || !fs.spend(size) {
		return nil, false
	}
	magic := func(i int) bool { return bytes.HasPrefix(b[i:], []byte("INDX")) }
	for i := 0; i+512 <= len(b); {
		if !magic(i) {
			i += 512
			continue
		}
		end := i + 512
		for end+512 <= len(b) && !magic(end) {
			end += 512
		}
		if end+512 > len(b) {
			end = len(b)
		}
		r, ok := ntfsFixup(b[i:end])
		if !ok {
			return nil, false
		}
		if names, ok = fs.entries(names, dir, r, 24, len(r)-24); !ok {
			return nil, false
		}
		i = end
	}
	return names, true
}

// entries reads the names of a part of an index, whose header is at the
// offset at. The names end before room bytes. An entry whose fields are wrong
// is not a name, and the next one is searched every 4 bytes.
func (fs *ntfsFS) entries(names []tskName, dir uint64, b []byte, at, room int) ([]tskName, bool) {
	le := binary.LittleEndian
	h := b[at:]
	from, used := le.Uint32(h), le.Uint32(h[4:])
	if from > used || used > uint32(room) {
		return nil, false
	}
	const addr = 1<<48 - 1
	for off, end := int(from), int(used); off+82 <= end; {
		e := h[off:]
		n, key := int(le.Uint16(e[8:])), int(le.Uint16(e[10:]))
		if key == 0 || key >= n || n%4 != 0 || n > end-off || le.Uint64(e[16:])&addr != dir {
			off += 4
			continue
		}
		off += n
		if e[81] == 2 {
			continue
		}
		ref := le.Uint64(e)
		t := tskName{name: ntfsText(e[82:min(82+2*int(e[80]), len(e))]), typ: tskReg, addr: ref & addr}
		if r := fs.recordAt(t.addr); r != nil {
			t.alloc = le.Uint16(r[22:])&1 != 0 && le.Uint16(r[16:]) == uint16(ref>>48)
		}
		if le.Uint32(e[72:])&0x10000000 != 0 {
			t.typ = tskDir
		}
		names = append(names, t)
	}
	return names, true
}
