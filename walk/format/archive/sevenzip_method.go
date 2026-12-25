//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package archive

import (
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"
	"slices"

	"github.com/xo/magic/walk/internal/bcj"
	"github.com/xo/magic/walk/internal/flate"
	"github.com/xo/magic/walk/internal/lzma"
)

// The identifiers of the coders that the walker decodes, as 7-Zip writes
// them in Methods.txt.
const (
	szIDCopy    = "\x00"
	szIDDelta   = "\x03"
	szIDX86     = "\x03\x03\x01\x03"
	szIDBCJ2    = "\x03\x03\x01\x1B"
	szIDPPC     = "\x03\x03\x02\x05"
	szIDIA64    = "\x03\x03\x04\x01"
	szIDARM     = "\x03\x03\x05\x01"
	szIDARMT    = "\x03\x03\x07\x01"
	szIDSPARC   = "\x03\x03\x08\x05"
	szIDARM64   = "\x0A"
	szIDRISCV   = "\x0B"
	szIDLZMA    = "\x03\x01\x01"
	szIDLZMA2   = "\x21"
	szIDDeflate = "\x04\x01\x08"
	szIDBZip2   = "\x04\x02\x02"
)

// szMethod decodes the input streams of the coder c to w. size is the size
// of its output, from the header.
type szMethod func(c *szCoder, in [][]byte, size int, w io.Writer) error

// szMethods holds the decoder of each method that takes its input streams
// whole. To add a method, add its identifier and its function here.
var szMethods = map[string]szMethod{
	szIDCopy:    szDecodeCopy,
	szIDLZMA:    szDecodeLZMA,
	szIDLZMA2:   szDecodeLZMA2,
	szIDDeflate: szDecodeDeflate,
	szIDBZip2:   szDecodeBZip2,
	szIDBCJ2:    szDecodeBCJ2,
	szIDPPMd:    szDecodePPMd,
}

// szFilters holds the filters of one stream, which change the data in
// place as it streams. Each function makes the state of the filter from
// the properties of the coder, and reports false for properties that
// 7-Zip rejects.
var szFilters = map[string]func(props []byte) (bcj.Converter, bool){
	szIDDelta: bcj.NewDelta,
	szIDX86:   bcj.NewX86,
	szIDPPC:   bcj.NewPPC,
	szIDIA64:  bcj.NewIA64,
	szIDARM:   bcj.NewARM,
	szIDARMT:  bcj.NewARMT,
	szIDSPARC: bcj.NewSPARC,
	szIDARM64: bcj.NewARM64,
	szIDRISCV: bcj.NewRISCV,
}

// szGraph decodes the coders of a folder.
type szGraph struct {
	f       *szFolder
	packs   [][]byte // the packed streams, in the order of f.packed
	firstIn []int    // the index of the first input stream of each coder
	keys    *szKeys  // the keys of the archive, for 7zAES
}

// decode writes the output of the coder j to w. depth counts the coders
// above it, so that a loop of bind pairs stops.
func (g *szGraph) decode(j int, w io.Writer, depth int) error {
	if j < 0 || j >= len(g.f.coders) || depth > len(g.f.coders) {
		return errSevenZip
	}
	c := &g.f.coders[j]
	if mk, ok := szFilters[c.id]; ok {
		conv, ok := mk(c.props)
		if !ok || c.numIn != 1 {
			return errSevenZip
		}
		fw := &bcj.Writer{C: conv, W: w}
		// After a fault, 7z writes the bytes that the filter holds too.
		err := g.input(g.firstIn[j], fw, depth)
		if werr := fw.Flush(); err == nil {
			err = werr
		}
		return err
	}
	m, ok := szMethods[c.id]
	if !ok && c.id != szIDAES {
		return errSevenZip
	}
	if c.id == szIDLZMA && g.f.sizes[j] == 0 {
		// 7z writes a stream of LZMA for each stream of BCJ2, and a file with
		// no code has no calls and no jumps. The decoder of LZMA rejects a
		// stream that gives nothing.
		return nil
	}
	// After a fault in an input, 7z decodes the bytes before it.
	in := make([][]byte, c.numIn)
	var fault error
	for k := range in {
		b, err := g.inputBytes(g.firstIn[j]+k, depth)
		if fault == nil {
			fault = err
		}
		in[k] = b
	}
	if c.id == szIDAES {
		m = g.keys.decode
	}
	if err := m(c, in, g.f.sizes[j], w); err != nil {
		return err
	}
	return fault
}

// input writes the input stream k to w: a packed stream, or the output of
// the coder that a bind pair gives to it.
func (g *szGraph) input(k int, w io.Writer, depth int) error {
	if b := slices.Index(g.f.bindIn, k); b >= 0 {
		return g.decode(g.f.bound[b], w, depth+1)
	}
	if p := slices.Index(g.f.packed, k); p >= 0 {
		if _, err := w.Write(g.packs[p]); err != nil {
			return fmt.Errorf("writing a packed stream: %w", err)
		}
		return nil
	}
	return errSevenZip
}

// inputBytes gives the input stream k whole, or the bytes before a fault. A
// packed stream is not copied.
func (g *szGraph) inputBytes(k int, depth int) ([]byte, error) {
	if p := slices.Index(g.f.packed, k); p >= 0 {
		return g.packs[p], nil
	}
	b := slices.Index(g.f.bindIn, k)
	if b < 0 || g.f.bound[b] < 0 || g.f.bound[b] >= len(g.f.sizes) {
		return nil, errSevenZip
	}
	buf := &szBuffer{max: g.f.sizes[g.f.bound[b]]}
	err := g.decode(g.f.bound[b], buf, depth+1)
	return buf.b, err
}

// szDecodeCopy is the method Copy.
func szDecodeCopy(_ *szCoder, in [][]byte, size int, w io.Writer) error {
	if len(in) != 1 {
		return errSevenZip
	}
	if _, err := w.Write(in[0][:min(size, len(in[0]))]); err != nil {
		return fmt.Errorf("writing the data of Copy: %w", err)
	}
	if size > len(in[0]) {
		return errSevenZip
	}
	return nil
}

// szDecodeLZMA is the method LZMA.
func szDecodeLZMA(c *szCoder, in [][]byte, size int, w io.Writer) error {
	if len(in) != 1 {
		return errSevenZip
	}
	if _, err := lzma.Decode(w, in[0], c.props, int64(size)); err != nil {
		return fmt.Errorf("decoding LZMA: %w", err)
	}
	return nil
}

// szDecodeLZMA2 is the method LZMA2.
func szDecodeLZMA2(c *szCoder, in [][]byte, size int, w io.Writer) error {
	if len(in) != 1 || len(c.props) != 1 {
		return errSevenZip
	}
	if _, err := lzma.Decode2(w, in[0], c.props[0], int64(size), false); err != nil {
		return fmt.Errorf("decoding LZMA2: %w", err)
	}
	return nil
}

// szDecodeDeflate is the method Deflate.
func szDecodeDeflate(_ *szCoder, in [][]byte, size int, w io.Writer) error {
	if len(in) != 1 {
		return errSevenZip
	}
	fr := flate.NewSevenZipReader(bytes.NewReader(in[0]))
	_, err := io.Copy(w, io.LimitReader(fr, int64(size)))
	_ = fr.Close()
	if err != nil {
		return fmt.Errorf("decoding deflate: %w", err)
	}
	return nil
}

// szDecodeBZip2 is the method BZip2.
func szDecodeBZip2(_ *szCoder, in [][]byte, size int, w io.Writer) error {
	if len(in) != 1 {
		return errSevenZip
	}
	if _, err := io.Copy(w, io.LimitReader(bzip2.NewReader(bytes.NewReader(in[0])), int64(size))); err != nil {
		return fmt.Errorf("decoding bzip2: %w", err)
	}
	return nil
}
