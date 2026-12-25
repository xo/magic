//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package archive

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/xo/magic/compress/arj"
	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/internal/binwalk"
)

// The limits, the flags and the types of a header of ARJ that 7z knows.
const (
	arjMaxHeader = 2600 // the longest data block of a header
	arjMaxName   = 255  // the longest part of a path that a system takes

	arjGarbled   = 0x01
	arjContinues = 0x04 // the file goes on in the next volume
	arjContinued = 0x08 // the file started in the volume before

	arjMain   = 2
	arjFolder = 3
)

// arjItem is a file or a folder of an ARJ archive.
type arjItem struct {
	name   string
	flags  byte
	method byte
	folder bool
	size   int64  // the size that the file decodes to
	packed []byte // up to the end of the archive when the archive is cut
}

// arjBlock reads the header at the start of b, as 7z does. It returns the
// data block, and the bytes after the header and its extended headers. The
// data block is empty at the end of the archive.
func arjBlock(b []byte) (block, rest []byte, ok bool) {
	if len(b) < arjData || b[0] != 0x60 || b[1] != 0xea {
		return nil, nil, false
	}
	n := int(binary.LittleEndian.Uint16(b[2:]))
	if n == 0 {
		return nil, b[arjData:], true
	}
	if n < arjMinHeader || n > arjMaxHeader || arjData+n+4 > len(b) {
		return nil, nil, false
	}
	block, rest = b[arjData:arjData+n], b[arjData+n:]
	if binwalk.CRC32(block) != binary.LittleEndian.Uint32(rest) {
		return nil, nil, false
	}
	rest = rest[4:]
	// 7z skips the extended headers, and does not look at their CRC.
	for {
		if len(rest) < 2 {
			return nil, nil, false
		}
		n := int(binary.LittleEndian.Uint16(rest))
		rest = rest[2:]
		if n == 0 {
			return block, rest, true
		}
		if n+4 > len(rest) {
			return nil, nil, false
		}
		rest = rest[n+4:]
	}
}

// arjName reads the name in a data block. A block that does not hold a name
// and a comment, each with a zero at its end, is not valid.
func arjName(block []byte) (string, bool) {
	first := int(block[0])
	if first < arjMinHeader || first > len(block) {
		return "", false
	}
	name, comment, ok := bytes.Cut(block[first:], []byte{0})
	return string(name), ok && bytes.IndexByte(comment, 0) >= 0
}

// arjItems reads the items of the archive at the start of b. 7z keeps the
// items before a header that is not valid. The first header must be a main
// header.
func arjItems(b []byte) []arjItem {
	block, rest, ok := arjBlock(b)
	if !ok || len(block) == 0 || block[6] != arjMain {
		return nil
	}
	if _, ok := arjName(block); !ok {
		return nil
	}
	var items []arjItem
	for {
		if block, rest, ok = arjBlock(rest); !ok || len(block) == 0 {
			return items
		}
		name, ok := arjName(block)
		if !ok {
			return items
		}
		packed := int(min(int64(binary.LittleEndian.Uint32(block[12:])), int64(len(rest))))
		items = append(items, arjItem{
			name:   name,
			flags:  block[4],
			method: block[5],
			folder: block[6] == arjFolder,
			size:   int64(binary.LittleEndian.Uint32(block[16:])),
			packed: rest[:packed],
		})
		rest = rest[packed:]
	}
}

// arjPath is the path that 7z gives an item. It drops the empty parts, and
// the parts "." and "..". A file whose last part goes gets the name "_", and
// a file with no name gets the name of the archive that binwalk-ng carved.
func arjPath(it *arjItem, off int) string {
	if it.folder {
		return arjClean(it.name)
	}
	if it.name == "" {
		return fmt.Sprintf("arj_%X", off)
	}
	dir, base := "", it.name
	if i := strings.LastIndexByte(it.name, '/'); i >= 0 {
		dir, base = arjClean(it.name[:i]), it.name[i+1:]
	}
	if base == "" || base == "." || base == ".." {
		base = "_"
	}
	if dir != "" {
		return dir + "/" + base
	}
	return base
}

// arjClean drops the parts "", "." and ".." of a path.
func arjClean(name string) string {
	parts := strings.Split(clean(name), "/")
	kept := parts[:0]
	for _, p := range parts {
		if p != ".." {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "/")
}

// arjTree holds what 7z leaves at each path: the item that wrote the file
// there, or arjIsFolder.
type arjTree struct {
	at    map[string]int
	holds map[string]bool // the folders that are not empty
	order []string        // the paths, in the order that they were made
}

const arjIsFolder = -1

// add puts item i, or a folder, at p.
func (t *arjTree) add(p string, i int) {
	if _, ok := t.at[p]; !ok {
		t.order = append(t.order, p)
	}
	t.at[p] = i
	if k := strings.LastIndexByte(p, '/'); k > 0 {
		t.holds[p[:k]] = true
	}
}

// folder makes the folder p and its parents. It fails where a file is, and
// at a part that is too long for the system.
func (t *arjTree) folder(p string) bool {
	for i := 0; i < len(p); {
		n := strings.IndexByte(p[i:], '/')
		if n < 0 {
			n = len(p) - i
		}
		dir := p[:i+n]
		at, ok := t.at[dir]
		switch {
		case ok && at != arjIsFolder, n > arjMaxName:
			return false
		case !ok:
			t.add(dir, arjIsFolder)
		}
		i += n + 1
	}
	return true
}

// file makes the file of item i at p. It takes the place of an earlier file
// or of an empty folder.
func (t *arjTree) file(p string, i int) {
	k := strings.LastIndexByte(p, '/')
	if k > 0 && !t.folder(p[:k]) || len(p)-k-1 > arjMaxName {
		return
	}
	if at, ok := t.at[p]; ok && at == arjIsFolder && t.holds[p] {
		return
	}
	t.add(p, i)
}

// extractARJ writes the files of the ARJ archive at off, as 7z writes them.
// binwalk-ng first carves the main header only, and 7z finds no file there.
// Then it carves all the data up to the end of the input.
//
//   - A file whose method 7z does not decode, and a garbled file, are empty.
//   - 7z writes nothing for an item that is split between volumes.
//   - A file keeps the bytes before a fault, and a file with a wrong CRC
//     stays. 7z reads ones after the end of the packed data.
//   - 7z gives no file the bit of execution, and makes a link a file.
func extractARJ(data []byte, off int, out *walk.Output) walk.Extraction {
	items := arjItems(data[off:])
	if len(items) == 0 {
		return walk.Extraction{}
	}
	if out == nil {
		return walk.Extraction{OK: true}
	}
	t := arjTree{at: map[string]int{}, holds: map[string]bool{}}
	for i := range items {
		it := &items[i]
		p := arjPath(it, off)
		switch {
		case it.flags&(arjContinues|arjContinued) != 0:
		case it.folder:
			t.folder(p)
		default:
			t.file(p, i)
		}
	}
	w := &writer{out: out}
	for _, p := range t.order {
		if w.stopped {
			break
		}
		if i := t.at[p]; i == arjIsFolder {
			w.wrote = out.CreateDirectory(p) || w.wrote
		} else {
			w.wrote = w.copy(p, items[i].open()) || w.wrote
		}
	}
	return w.result()
}

// open returns the content of a file, or nil when 7z decodes none.
func (it *arjItem) open() io.Reader {
	switch {
	case it.flags&arjGarbled != 0:
		return nil
	case it.method == 0:
		return bytes.NewReader(it.packed)
	}
	r, err := arj.NewReader(bufio.NewReader(io.MultiReader(bytes.NewReader(it.packed), ones{})), int(it.method), it.size)
	if err != nil {
		return nil
	}
	return r
}

// ones is a reader of 0xff bytes that does not end.
type ones struct{}

func (ones) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0xff
	}
	return len(p), nil
}
