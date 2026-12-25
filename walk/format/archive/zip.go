//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2024 devttys0 and the contributors of binwalk-ng. Under the MIT license, in LICENSE.
//
// This file translates src/formats/zip.rs of binwalk-ng, whose parser is in
// the package zipsig. binwalk-ng extracts a ZIP archive with 7z, from
// src/formats/sevenzip.rs, and extractZIP writes the files that 7z writes.

package archive

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/format/internal/zipsig"
	"github.com/xo/magic/walk/internal/flate"
)

// ZIP is the signature "zip" of binwalk-ng.
var ZIP = &walk.Signature{
	Name:        "zip",
	Magic:       [][]byte{[]byte("PK\x03\x04")},
	Description: "ZIP archive",
	Parse:       zipsig.Parse,
	Extract:     extractZIP,
	Carve:       true,
}

// extractZIP writes the members of the ZIP archive at off, as 7z writes
// them from the bytes that binwalk-ng carves, which are the data from off.
// It reads the central directory as 7z does. When the bytes have no
// central directory that it can read, it follows the local file headers.
// 7z writes an empty file for a member that it cannot decode, such as one that
// is encrypted, and so does the walker for each method that it cannot decode.
func extractZIP(data []byte, off int, out *walk.Output) walk.Extraction {
	if _, err := zipsig.Parse(data, off); err != nil {
		return walk.Extraction{}
	}
	if out == nil {
		return walk.Extraction{OK: true}
	}
	b := data[off:]
	// 7z gives a file with no name the name of the archive, which binwalk-ng
	// carves as zip_<offset>.bin.
	w := &writer{out: out, sevenZip: true, noName: fmt.Sprintf("zip_%X", off)}
	entries, ok := zipCentral(b)
	if !ok {
		zipLocal(w, b)
		return w.result()
	}
	for _, e := range entries {
		if w.stopped {
			break
		}
		zipEntry(w, b, e)
	}
	return w.result()
}

// zipCentralEntry is an entry of the central directory.
type zipCentralEntry struct {
	creator, flags, method int
	crc                    uint32
	csize, usize, local    int
	disk                   int
	attrs                  uint32
	name                   string
}

// zipCentral reads the central directory of b, as 7z finds it: it ends at
// the last end of central directory, and starts the size of the directory
// before it. The archive starts where the directory starts less its offset.
// b starts with a local header, and 7z uses the directory only when the
// archive starts there too. When it starts before b, or after the start of
// b, such as at a second archive that follows the first, 7z reads the local
// headers instead. It does so too when the directory does not fit its size, or
// when its first entry does not match the first local header.
func zipCentral(b []byte) ([]zipCentralEntry, bool) {
	const eocdSize, centralSize = 22, 46
	from := max(0, len(b)-(65535+eocdSize))
	end := bytes.LastIndex(b[from:], []byte("PK\x05\x06"))
	if end < 0 {
		return nil, false
	}
	end += from
	if end+eocdSize > len(b) {
		return nil, false
	}
	le := binary.LittleEndian
	disk, count := int(le.Uint16(b[end+4:])), int(le.Uint16(b[end+10:]))
	start := end - int(le.Uint32(b[end+12:]))
	if start < 0 {
		return nil, false
	}
	var entries []zipCentralEntry
	p := start
	for len(entries) < count {
		if p+centralSize > end || !bytes.HasPrefix(b[p:], []byte("PK\x01\x02")) {
			return nil, false
		}
		n, x, c := int(le.Uint16(b[p+28:])), int(le.Uint16(b[p+30:])), int(le.Uint16(b[p+32:]))
		if p+centralSize+n+x+c > end {
			return nil, false
		}
		entries = append(entries, zipCentralEntry{
			creator: int(le.Uint16(b[p+4:])),
			flags:   int(le.Uint16(b[p+8:])),
			method:  int(le.Uint16(b[p+10:])),
			crc:     le.Uint32(b[p+16:]),
			csize:   int(le.Uint32(b[p+20:])),
			usize:   int(le.Uint32(b[p+24:])),
			disk:    disk | int(le.Uint16(b[p+34:])),
			attrs:   le.Uint32(b[p+38:]),
			local:   int(le.Uint32(b[p+42:])),
			name:    zipName(b[p+centralSize : p+centralSize+n]),
		})
		p += centralSize + n + x + c
	}
	shift := start - int(le.Uint32(b[end+16:]))
	if p != end || shift > 0 || len(entries) == 0 {
		return nil, false
	}
	inside, kept := false, entries[:0]
	for _, e := range entries {
		switch p := e.local + shift; {
		case p >= 0:
			// When the offset of the directory is too large, 7z moves each local
			// header by the difference. It reads the first local header before the
			// directory, and the two must match.
			if e.local = p; p == 0 && !zipSameLocal(b, e) {
				return nil, false
			}
			inside = true
		case !zipLocalAt(b, e.local) || !zipSameLocal(b[e.local:], e):
			// 7z drops an entry before the start, unless its header is where the
			// entry says.
			continue
		}
		kept = append(kept, e)
	}
	// 7z does not use a directory whose entries are all before the start.
	return kept, inside
}

// zipName is the name of a member, which 7z ends at the first NUL.
func zipName(b []byte) string {
	name, _, _ := bytes.Cut(b, []byte{0})
	return string(name)
}

// zipLocalAt reports whether a local file header is at p in b.
func zipLocalAt(b []byte, p int) bool {
	return p >= 0 && p+zipsig.LocalHeaderSize <= len(b) && bytes.HasPrefix(b[p:], []byte("PK\x03\x04"))
}

// zipEntry writes one member of the central directory. When its local
// header is missing, is on another disk, or does not match the entry, 7z
// writes an empty file, also for an entry that is encrypted.
// Else it writes the data that it decodes, up to the size of the member,
// and keeps the bytes before an error of the data.
func zipEntry(w *writer, b []byte, e zipCentralEntry) {
	// 7z reads the mode of Unix only when the creator is Unix.
	const unix = 3
	h := zip.FileHeader{Name: e.name, ExternalAttrs: e.attrs}
	if e.creator>>8 == unix {
		h.CreatorVersion = uint16(e.creator)
	}
	mode := h.Mode()
	m := member{name: e.name, mode: mode}
	if strings.HasSuffix(e.name, "/") {
		m.mode |= fs.ModeDir
	}
	if m.mode.IsDir() {
		w.write(m)
		return
	}
	if m.mode = 0; h.CreatorVersion != 0 && e.attrs>>16&0o170000 == 0o100000 {
		m.mode = mode & fs.ModePerm
	}
	p := e.local
	if e.disk != 0 || !zipLocalAt(b, p) || !zipSameLocal(b[p:], e) {
		w.write(m)
		return
	}
	le := binary.LittleEndian
	start := p + zipsig.LocalHeaderSize + int(le.Uint16(b[p+26:])) + int(le.Uint16(b[p+28:]))
	if start > len(b) {
		w.write(m)
		return
	}
	r := zipDecoder(bytes.NewReader(b[start:min(start+e.csize, len(b))]), e.flags, e.method, int64(e.usize))
	if r == nil {
		w.write(m)
		return
	}
	if mode&fs.ModeSymlink != 0 {
		target, _ := io.ReadAll(io.LimitReader(r, 4096))
		m.mode, m.link = mode, string(target)
		w.write(m)
		return
	}
	m.data = r
	w.write(m)
}

// zipSameLocal reports whether the local header at the start of b matches
// the entry e of the central directory, as 7z compares them: the method,
// the flags, and without a data descriptor, the sizes and the CRC-32, which
// can be 0 in the central directory.
func zipSameLocal(b []byte, e zipCentralEntry) bool {
	le := binary.LittleEndian
	flags, method := int(le.Uint16(b[6:])), int(le.Uint16(b[8:]))
	if method != e.method {
		return false
	}
	if flags != e.flags {
		mask := 0xffff
		switch {
		case method == int(zip.Deflate):
			mask = 0x7ff9
		case method <= 6:
			mask = 0x7fff
		}
		if (flags^e.flags)&0x800 != 0 && zipASCII(e.name) {
			mask &^= 0x800
		}
		if flags&mask != e.flags&mask {
			return false
		}
	}
	if flags&8 != 0 {
		return true
	}
	crc := le.Uint32(b[14:])
	return int(le.Uint32(b[18:])) == e.csize && int(le.Uint32(b[22:])) == e.usize && (crc == e.crc || e.crc == 0)
}

// zipASCII reports whether s holds only ASCII.
func zipASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// zipFillReader is the input of the decoder of deflate. 7z reads the bits
// of a stream that is cut short as if 0xFF bytes followed it, and decodes
// the codes that start in the first of those bytes. So ReadByte, which
// gives the bits of the codes, gives 4 bytes of 0xFF after the data. Read,
// which gives the bytes of a stored block, gives only the data.
type zipFillReader struct {
	r    *bufio.Reader
	fill int
}

func (z *zipFillReader) Read(p []byte) (int, error) {
	return z.r.Read(p) //nolint:wrapcheck // a reader returns io.EOF as it is
}

func (z *zipFillReader) ReadByte() (byte, error) {
	c, err := z.r.ReadByte()
	if err == nil || z.fill >= 4 {
		return c, err //nolint:wrapcheck // a reader returns io.EOF as it is
	}
	z.fill++
	return 0xff, nil
}

// zipDecoder returns the reader of the data of a member, which gives at
// most size bytes, or nil for data that is encrypted, or whose method the
// walker cannot decode.
func zipDecoder(raw io.Reader, flags, method int, size int64) io.Reader {
	if flags&1 != 0 {
		return nil
	}
	switch method {
	case int(zip.Store):
		// 7z copies at most the unpacked size of a stored member, even when
		// its packed size is larger.
		return io.LimitReader(raw, size)
	case int(zip.Deflate):
		return io.LimitReader(flate.NewSevenZipReader(&zipFillReader{r: bufio.NewReader(raw)}), size)
	}
	return nil
}

// zipDescriptor is the signature of a data descriptor.
var zipDescriptor = []byte("PK\x07\x08")

// zipLocal writes the members of the local file headers in b, as 7z reads
// an archive without a central directory. A member whose sizes follow its
// data, in a data descriptor, ends at the first descriptor whose size of
// compressed data is the distance from the start of the data. Without one,
// the member runs to the end of b, and is the last. A member that is cut
// short keeps the bytes that b holds. Only the methods stored and deflated
// are decoded.
func zipLocal(w *writer, b []byte) {
	le := binary.LittleEndian
	next, found := 0, false
	for zipLocalAt(b, next) && !w.stopped {
		// 7z accepts headers that zipsig.Header rejects, such as one with a
		// method that is not known.
		h := b[next:]
		flags, method, size := int(le.Uint16(h[6:])), int(le.Uint16(h[8:])), int64(le.Uint32(h[22:]))
		nameEnd := next + zipsig.LocalHeaderSize + int(le.Uint16(h[26:]))
		dataStart := nameEnd + int(le.Uint16(h[28:]))
		long := dataStart > len(b)
		if long && found {
			return
		}
		if !found && (long || bytes.IndexByte(b[next+zipsig.LocalHeaderSize:nameEnd], 0) >= 0) {
			// To find the first header, 7z skips one that passes the end, or
			// whose name has a NUL.
			i := bytes.Index(b[next+1:], []byte("PK\x03\x04"))
			if i < 0 {
				return
			}
			next += 1 + i
			continue
		}
		found = true
		name := zipName(b[next+zipsig.LocalHeaderSize : nameEnd])
		end := dataStart + int(le.Uint32(h[18:])) // the compressed size
		if flags&8 != 0 {
			end, next = len(b), len(b)
			for i := dataStart; ; i++ {
				j := bytes.Index(b[i:], zipDescriptor)
				if j < 0 || i+j+16 > len(b) {
					break
				}
				i += j
				if int(le.Uint32(b[i+8:])) == i-dataStart {
					end, next = i, i+16
					break
				}
			}
		} else {
			end = min(end, len(b))
			next = end
		}
		content := bytes.NewReader(b[dataStart:end])
		if flags&8 != 0 {
			size = 1<<63 - 1
		}
		switch {
		case strings.HasSuffix(name, "/"):
			w.write(member{name: name, mode: fs.ModeDir | 0o755})
		default:
			w.write(member{name: name, mode: 0o644, data: zipDecoder(content, flags, method, size)})
		}
	}
}
