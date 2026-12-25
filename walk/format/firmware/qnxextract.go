//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2024 devttys0 and the contributors of binwalk-ng. Under the MIT license, in LICENSE.
//
// This file translates the extractor of src/formats/qnx.rs of binwalk-ng, and
// the parts of src/lib.rs and src/decompress.rs of the crate qnx-ifs 0.2.0 of
// binwalk-ng that it calls. qnx-ifs is under the MIT license.

package firmware

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"strings"

	"github.com/xo/magic/compress/ucl"
	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/internal/flate"
	"github.com/xo/magic/walk/internal/lzo"
)

// qnxMaxDecompressed is max_decompressed of Limits: the most bytes of a file
// system that the walker decompresses.
const qnxMaxDecompressed = 256 << 20

// qnxDir is a folder whose mode extractQNXIFS sets after it wrote the files.
type qnxDir struct {
	path string
	mode uint32
}

// extractQNXIFS is extract_qnx_ifs. It makes every folder first, then the
// files, the links and the devices, and sets the modes of the folders last.
// When one entry fails, the extraction fails.
func extractQNXIFS(data []byte, off int, out *walk.Output) walk.Extraction {
	d := data[off:]
	fs, visits := d, qnxMaxDirents(d)
	var entries []qnxEntry
	visit := func(e qnxEntry) { entries = append(entries, e) }
	var size int
	if bytes.HasPrefix(d, []byte(qnxImageSignature)) {
		h, ok := qnxImageFS(d, &visits, visit)
		if !ok {
			return walk.Extraction{}
		}
		size = h.imageSize
	} else {
		h, ok := qnxStartupHeader(d)
		if !ok {
			return walk.Extraction{}
		}
		if fs, ok = qnxFilesystem(d, h); !ok {
			return walk.Extraction{}
		}
		if fs, entries, ok = qnxFindImage(fs); !ok {
			return walk.Extraction{}
		}
		size = h.storedSize
	}
	r := walk.Extraction{OK: true, Size: size, HasSize: true}
	if out != nil {
		r.OK = writeQNXIFS(fs, entries, out)
	}
	return r
}

// qnxFilesystem is the first part of parse_from_startup: the bytes after the
// startup program, decompressed. The header can give the size of the file
// system, which must be there, and cuts what follows it.
func qnxFilesystem(d []byte, h qnxStartup) ([]byte, bool) {
	if h.storedSize > len(d) {
		return nil, false
	}
	fs, ok := qnxDecompress(d[h.startupSize:h.storedSize], h.compress)
	if !ok || h.imagefsSize > len(fs) {
		return nil, false
	}
	if h.imagefsSize != 0 {
		fs = fs[:h.imagefsSize]
	}
	return fs, true
}

// qnxFindImage is the second part of parse_from_startup: the first signature
// in fs with a header and directory entries that are valid. It returns the
// bytes from that header, and the entries.
func qnxFindImage(fs []byte) ([]byte, []qnxEntry, bool) {
	visits := qnxMaxDirents(fs)
	for visits > 0 {
		i := bytes.Index(fs, []byte(qnxImageSignature))
		if i < 0 {
			break
		}
		fs = fs[i:]
		var entries []qnxEntry
		if _, ok := qnxImageFS(fs, &visits, func(e qnxEntry) { entries = append(entries, e) }); ok {
			return fs, entries, true
		}
		fs = fs[1:]
	}
	return nil, nil, false
}

// writeQNXIFS writes entries to out. The data of the files is in fs, which
// starts at the header of the file system.
func writeQNXIFS(fs []byte, entries []qnxEntry, out *walk.Output) bool {
	ok := true
	var dirs []qnxDir
	for _, e := range entries {
		if e.mode&qnxIFMT != qnxIFDIR {
			continue
		}
		if out.CreateDirectory(string(e.path)) {
			dirs = append(dirs, qnxDir{string(e.path), e.mode & 0o7777})
		} else {
			ok = false
		}
	}
	for _, e := range entries {
		if e.mode&qnxIFMT == qnxIFDIR {
			continue
		}
		p := string(e.path)
		if !out.CreateDirectory(qnxParent(p)) || !writeQNXEntry(fs, e, p, out) {
			ok = false
			continue
		}
		out.SetOwnership(p, e.uid, e.gid)
		if e.mode&qnxIFMT != qnxIFLNK {
			out.SetMode(p, e.mode&0o7777)
		}
	}
	if !ok {
		return false
	}
	for _, d := range dirs {
		out.SetMode(d.path, d.mode)
	}
	return true
}

// writeQNXEntry writes one entry that is not a folder to p.
func writeQNXEntry(fs []byte, e qnxEntry, p string, out *walk.Output) bool {
	// The number of a device has 6 bits of major and 10 bits of minor number.
	major, minor := int(e.rdev>>10&0x3F), int(e.rdev&0x3FF)
	switch e.mode & qnxIFMT {
	case qnxIFREG:
		return out.CarveFile(p, fs, e.offset, e.size)
	case qnxIFLNK:
		return out.CreateSymlink(p, string(e.target))
	case qnxIFCHR:
		return out.CreateCharDevice(p, major, minor)
	case qnxIFBLK:
		return out.CreateBlockDevice(p, major, minor)
	case qnxIFIFO:
		return out.CreateFIFO(p)
	case qnxIFSOCK:
		return out.CreateSocket(p)
	case qnxIFNAM:
		// The name of a semaphore or of shared memory. No other system has
		// such a file, so binwalk-ng writes its number as text.
		return out.CreateFile(p, fmt.Appendf(nil, "n %d %d", major, minor))
	}
	return false
}

// qnxParent is Path::parent of Rust, for ensure_parent of qnx.rs: the folder
// of p, without the parts "" and ".", or "" at the root.
func qnxParent(p string) string {
	var parts []string
	for s := range strings.SplitSeq(p, "/") {
		if s != "" && s != "." {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts[:max(len(parts)-1, 0)], "/")
}

// qnxDecompress is decompress_region.
func qnxDecompress(region []byte, compress byte) ([]byte, bool) {
	switch compress {
	case qnxStored:
		return region, true
	case qnxZlib:
		if bytes.HasPrefix(region, []byte("\x1f\x8b")) {
			return qnxGunzip(region)
		}
		return qnxUnzlib(region)
	case qnxLZO:
		// The crate decodes a block with the crate lzo, which lzo.DecodeStrict
		// copies.
		return qnxBlocks(region, lzo.DecodeStrict)
	case qnxUCL:
		return qnxBlocks(region, func(b []byte, limit int) ([]byte, error) {
			return ucl.DecodeNRV2B(nil, b, limit)
		})
	}
	return nil, false
}

// qnxBlocks is lzo_chunks and ucl_chunks: blocks, each after its size in two
// bytes, up to a size of 0. A block gives at most 64 KiB.
func qnxBlocks(region []byte, decode func([]byte, int) ([]byte, error)) ([]byte, bool) {
	const maxBlock = 64 << 10
	var out []byte
	for {
		if len(region) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(region))
		if region = region[2:]; n == 0 {
			return out, true
		}
		if n > len(region) {
			return nil, false
		}
		if len(out) == qnxMaxDecompressed {
			return nil, false
		}
		b, err := decode(region[:n], min(maxBlock, qnxMaxDecompressed-len(out)))
		if err != nil {
			return nil, false
		}
		out = append(out, b...)
		region = region[n:]
	}
}

// qnxInflate appends the inflated data of the start of region to out, and
// returns the bytes of region after it.
func qnxInflate(out, region []byte) ([]byte, []byte, bool) {
	br := bytes.NewReader(region)
	// The buffer grows with the data, and never by a size that a header gives.
	buf := bytes.NewBuffer(out)
	n, err := io.Copy(buf, io.LimitReader(flate.NewReader(br), int64(qnxMaxDecompressed-len(out))+1))
	if err != nil || n > int64(qnxMaxDecompressed-len(out)) {
		return nil, nil, false
	}
	return buf.Bytes(), region[len(region)-br.Len():], true
}

// qnxUnzlib is ZlibDecoder of flate2, which zlib_stream reads: one stream,
// with the checks of its header and its Adler-32 of miniz_oxide. It ignores
// the bytes after the stream.
func qnxUnzlib(region []byte) ([]byte, bool) {
	const (
		headerSize = 2
		dictionary = 0x20
		maxWindow  = 7 // 32 KiB
	)
	if len(region) < headerSize {
		return nil, false
	}
	cmf, flg := region[0], region[1]
	if binary.BigEndian.Uint16(region)%31 != 0 || cmf&0x0F != 8 || cmf>>4 > maxWindow || flg&dictionary != 0 {
		return nil, false
	}
	out, rest, ok := qnxInflate(nil, region[headerSize:])
	if !ok || len(rest) < adler32.Size || binary.BigEndian.Uint32(rest) != adler32.Checksum(out) {
		return nil, false
	}
	return out, true
}

// qnxGunzip is MultiGzDecoder of flate2, which zlib_stream reads for data
// with the magic of gzip: one gzip stream after another, to the end of
// region. Any other bytes after a stream are an error.
func qnxGunzip(region []byte) ([]byte, bool) {
	const trailerSize = 8
	var out []byte
	for len(region) > 0 {
		n, ok := qnxGzipHeader(region)
		if !ok {
			return nil, false
		}
		start := len(out)
		if out, region, ok = qnxInflate(out, region[n:]); !ok {
			return nil, false
		}
		if len(region) < trailerSize ||
			binary.LittleEndian.Uint32(region) != crc32.ChecksumIEEE(out[start:]) ||
			binary.LittleEndian.Uint32(region[4:]) != uint32(len(out)-start) {
			return nil, false
		}
		region = region[trailerSize:]
	}
	return out, true
}

// qnxGzipHeader is GzHeaderParser of flate2. It returns the size of the
// header of a gzip stream.
func qnxGzipHeader(d []byte) (int, bool) {
	const (
		fixedSize   = 10
		flagCRC     = 0x02
		flagExtra   = 0x04
		flagName    = 0x08
		flagComment = 0x10
		reserved    = 0xE0
		maxText     = 65535 // MAX_HEADER_BUF
	)
	if len(d) < fixedSize || !bytes.HasPrefix(d, []byte("\x1f\x8b\x08")) || d[3]&reserved != 0 {
		return 0, false
	}
	flags, n := d[3], fixedSize
	if flags&flagExtra != 0 {
		if len(d) < n+2 {
			return 0, false
		}
		if n += 2 + int(binary.LittleEndian.Uint16(d[n:])); n > len(d) {
			return 0, false
		}
	}
	for _, flag := range []byte{flagName, flagComment} {
		if flags&flag == 0 {
			continue
		}
		i := bytes.IndexByte(d[n:], 0)
		if i < 0 || i > maxText {
			return 0, false
		}
		n += i + 1
	}
	if flags&flagCRC != 0 {
		if len(d) < n+2 || binary.LittleEndian.Uint16(d[n:]) != uint16(crc32.ChecksumIEEE(d[:n])) {
			return 0, false
		}
		n += 2
	}
	return n, true
}
