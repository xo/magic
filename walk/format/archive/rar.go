//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2024 devttys0 and the contributors of binwalk-ng. Under the MIT license, in LICENSE.
//
// This file translates src/formats/rar.rs of binwalk-ng. binwalk-ng extracts
// a RAR archive with its own code, through the crate rars. The walker reads
// the archive with github.com/xo/magic/compress/rar, a port of rars (D68).
//
// The port follows a later version of rars than binwalk-ng, which uses 0.13.4.
// When a damaged header of RAR 2.0 gives a file too large a size, the walker
// takes the data up to the place where its checksum is right. rars 0.13.4
// fails there.

package archive

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/xo/magic/compress/rar"
	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/internal/binwalk"
)

// RAR is the signature "rar" of binwalk-ng. "RE~^" is the magic of RAR
// 1.3, and "Rar!" that of RAR 1.5 to 5.
var RAR = &walk.Signature{
	Name:        "rar",
	Magic:       [][]byte{[]byte("RE~^"), []byte("Rar!\x1A\x07")},
	Description: "RAR archive",
	Parse:       parseRAR,
	Extract:     extractRAR,
}

var rarStruct = binwalk.Struct{
	{Name: "magic_p1", Type: "u32"},
	{Name: "magic_p2", Type: "u16"},
	{Name: "version", Type: "u8"},
}

// rarEOF is the marker of the end of an archive of each version of RAR.
var rarEOF = map[int][]byte{
	4: []byte("\xC4\x3D\x7B\x00\x40\x07\x00"),
	5: []byte("\x1d\x77\x56\x51\x03\x05\x04\x00"),
}

// parseRAR is rar_parser, with parse_rar_archive_header. When it finds no
// marker of the end, the match has no size and a low confidence, and its
// description says so. RAR 1.3 has no marker of the end.
func parseRAR(data []byte, off int) (walk.Match, error) {
	version, ok := rarVersion(data[off:])
	if !ok {
		return walk.Match{}, walk.ErrNoMatch
	}
	m := walk.Match{Offset: off, Confidence: walk.Low}
	extra := ""
	if size, ok := rarSize(data[off:], version); ok {
		m.Size = size
		m.Confidence = walk.Medium
	} else {
		extra = " (failed to locate RAR EOF)"
	}
	m.Description = fmt.Sprintf("RAR archive, version: %d, total size: %d bytes%s", version, m.Size, extra)
	return m, nil
}

// rarVersion is parse_rar_archive_header: the version of the archive that
// data starts with. The byte of the version is 0 for RAR 4 and 1 for RAR 5.
func rarVersion(data []byte) (int, bool) {
	if bytes.HasPrefix(data, []byte("RE~^")) {
		return 13, true
	}
	h, ok := rarStruct.Parse(data, false)
	if !ok {
		return 0, false
	}
	switch h["version"] {
	case 0:
		return 4, true
	case 1:
		return 5, true
	}
	return 0, false
}

// rarSize is get_rar_size: the end of the first marker of the end of an
// archive of version in data.
func rarSize(data []byte, version int) (int, bool) {
	eof, ok := rarEOF[version]
	if !ok {
		return 0, false
	}
	i := bytes.Index(data, eof)
	if i < 0 {
		return 0, false
	}
	return i + len(eof), true
}

// extractRAR is extract_rar. The archive runs to the end of the input, not to
// the end of the match. binwalk-ng gives no password, and does not extract
// links. One entry that fails makes the extraction fail, so extractRAR stops
// there: binwalk-ng then removes what it wrote.
func extractRAR(data []byte, off int, out *walk.Output) walk.Extraction {
	if off < 0 || off > len(data) {
		return walk.Extraction{}
	}
	data = data[off:]
	ar, err := rar.NewReader(bytes.NewReader(data), int64(len(data)), nil)
	if err != nil {
		return walk.Extraction{}
	}
	r := walk.Extraction{OK: true}
	if version, ok := rarVersion(data); ok {
		r.Size, r.HasSize = rarSize(data, version)
	}
	if out == nil {
		return r
	}
	for _, f := range ar.Files {
		if !extractRAREntry(ar, f, out) {
			r.OK = false
			break
		}
	}
	return r
}

// extractRAREntry writes one entry of the archive, as extract_to of rars with
// the callback of extract_rar.
func extractRAREntry(ar *rar.Reader, f *rar.File, out *walk.Output) bool {
	// A redirection of RAR 5 is left out, and its data is not read. A kind of
	// redirection that compress/rar does not know has only a target.
	if ar.Format >= rar.RAR50 && (f.Link != rar.LinkNone || f.Linkname != "") {
		return true
	}
	src, err := f.Open()
	if err != nil {
		return false
	}
	defer func() { _ = src.Close() }()
	if f.Link != rar.LinkNone {
		return checkRARLink(src)
	}
	name, ok := rarName(f)
	if !ok {
		return false
	}
	if f.Dir {
		return out.CreateDirectory(name)
	}
	// create_file_writer makes the folder of the file.
	if !parent(out, name) || !out.CreateFile(name, nil) {
		return false
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !out.AppendFile(name, buf[:n]) {
			return false
		}
		if err != nil {
			return errors.Is(err, io.EOF)
		}
	}
}

// maxRARLink is the most bytes that the walker decodes of the target of a
// link, which it does not write. rars has no such limit.
const maxRARLink = 16 << 20

// checkRARLink reads the target of a symbolic link of RAR 1.5 to 4, which is
// the data of its entry. rars leaves the link out, but an entry whose data is
// damaged fails. It does not look at the target itself.
func checkRARLink(src io.Reader) bool {
	n, err := io.Copy(io.Discard, io.LimitReader(src, maxRARLink))
	return n < maxRARLink && (err == nil || errors.Is(err, rar.ErrLink))
}

// rarName is the path of an entry in the output. binwalk-ng takes the bytes
// of the name as rars gives them. So a backslash of a name of RAR 1.3 to 4 is
// a part of the name of the file, and does not separate folders. It reports
// false for a name that Linux refuses, such as one with a zero byte.
func rarName(f *rar.File) (string, bool) {
	name := f.RawName
	if name == "" {
		name = f.Name
	}
	var parts []string
	for part := range strings.SplitSeq(binwalk.Lossy([]byte(name)), "/") {
		switch part {
		case "", ".":
		case "..":
			parts = parts[:max(len(parts)-1, 0)]
		default:
			parts = append(parts, part)
		}
	}
	for _, part := range parts {
		if len(part) > 255 || strings.IndexByte(part, 0) >= 0 {
			return "", false
		}
	}
	return strings.Join(parts, "/"), true
}
