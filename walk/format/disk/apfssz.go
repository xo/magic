//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package disk

import (
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/xo/magic/walk"
)

// extractAPFS writes the files of the APFS container at off, as 7z writes
// them.
func extractAPFS(data []byte, off int, out *walk.Output) walk.Extraction {
	a, sb, err := openAPFS(data[off:])
	if err != nil {
		return walk.Extraction{}
	}
	supers, err := a.volumes(sb)
	if err != nil || len(supers) == 0 {
		return walk.Extraction{}
	}
	var vols []*apfsVolume
	for _, s := range supers {
		v, err := a.volume(s)
		if err != nil {
			return walk.Extraction{}
		}
		vols = append(vols, v)
	}
	if out == nil {
		return walk.Extraction{OK: true}
	}
	for i, v := range vols {
		prefix := ""
		if len(vols) > 1 {
			prefix = fmt.Sprintf("Volume%d/", i+1)
			out.CreateDirectory(prefix)
		}
		if !a.write(v, prefix, out) {
			return walk.Extraction{}
		}
	}
	return walk.Extraction{OK: true}
}

// write writes the files of v. It is false when out refuses the data.
func (a *apfs) write(v *apfsVolume, prefix string, out *walk.Output) bool {
	folders := map[uint64]apfsEntry{}
	named := map[uint64]bool{inoRoot: true, inoPrivate: true}
	for _, e := range v.entries {
		named[e.id] = true
		if n := v.inodes[e.id]; n != nil && n.mode&modeType == modeDir {
			folders[e.id] = e
		}
	}
	for _, e := range v.entries {
		p, ok := apfsPath(e, folders)
		if !ok {
			continue
		}
		p = prefix + p
		switch n := v.inodes[e.id]; {
		case n == nil:
			szCreate(out, p, nil)
		case n.mode&modeType == modeDir:
			out.CreateDirectory(p)
		case !a.file(v, n, p, out, true):
			return false
		}
	}
	// A file without a name in a folder.
	for _, n := range v.order {
		if !named[n.id] && n.mode&modeType != modeDir && !a.file(v, n, fmt.Sprintf("%snode%d.%s", prefix, n.id, apfsClean(n.name)), out, false) {
			return false
		}
	}
	return true
}

// apfsPath returns the path of e. It is false when e is not under the root.
func apfsPath(e apfsEntry, folders map[uint64]apfsEntry) (string, bool) {
	parts := []string{apfsClean(e.name)}
	for range apfsDepth {
		if e.parent == inoRoot {
			slices.Reverse(parts)
			return strings.Join(parts, "/"), true
		}
		var ok bool
		if e, ok = folders[e.parent]; !ok {
			return "", false
		}
		parts = append(parts, apfsClean(e.name))
	}
	return "", false
}

// apfsDepth is the most folders in a path.
const apfsDepth = 1000

// apfsClean returns a name as 7z writes it.
func apfsClean(name string) string { return strings.ReplaceAll(name, "/", "_") }

// file writes the file n at p. With attrs, it writes each extended attribute
// that 7z writes, as a file "name:attribute".
func (a *apfs) file(v *apfsVolume, n *apfsInode, p string, out *walk.Output, attrs bool) bool {
	var link, packed, resource *apfsAttr
	for i := range n.attrs {
		switch t := &n.attrs[i]; t.name {
		case "com.apple.fs.symlink":
			link = t
		case "com.apple.decmpfs":
			packed = t
		case "com.apple.ResourceFork":
			resource = t
		}
	}
	if n.mode&modeType == modeLink && link != nil {
		target := strings.TrimRight(string(a.attr(v, link, 1<<16)), "\x00")
		switch t := strings.TrimLeft(target, "/"); {
		case t == "":
		case slices.Contains(strings.Split(t, "/"), ".."):
			szCreate(out, p, nil)
		default:
			out.CreateSymlink(p, target)
		}
		return true
	}
	data := a.content(v, n.stream, n.size)
	hide := false
	if n.flags&inoCompressed != 0 && packed != nil {
		var f cmpFile
		if f, hide = cmpOpen(a.attr(v, packed, cmpBlock), n.real); hide && !n.plain {
			var fork []byte
			if resource != nil {
				// More than one file can name the same fork.
				fork = a.attr(v, resource, a.forks)
				a.forks -= len(fork)
			}
			data = f.content(fork)
		}
	}
	if !a.put(out, p, data) {
		return false
	}
	if n.mode&modeType == modeRegular && n.mode&0o111 != 0 {
		out.MakeExecutable(p)
	}
	for i := 0; attrs && i < len(n.attrs); i++ {
		t := &n.attrs[i]
		if t == link || hide && (t == packed || t == resource) {
			continue
		}
		data := a.content(v, t.stream, t.size)
		if t.inline {
			data = func(yield func([]byte) bool) { yield(t.data) }
		}
		if !a.put(out, p+":"+strings.ReplaceAll(apfsClean(t.name), ":", "_"), data) {
			return false
		}
	}
	return true
}

// put writes a file. It is false when out refuses the data.
func (a *apfs) put(out *walk.Output, p string, data iter.Seq[[]byte]) bool {
	if !szCreate(out, p, nil) {
		return true
	}
	for b := range data {
		if len(b) > 0 && !out.AppendFile(p, b) {
			return false
		}
	}
	return true
}

// content gives the first size bytes of a stream. A hole in a file has the
// block 0, and 7z reads the first blocks of the image for it, not zeros. The
// walker gives what 7z gives.
func (a *apfs) content(v *apfsVolume, stream, size uint64) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		s := v.extents[stream]
		if s == nil || s.broken || s.size < size {
			return
		}
		for _, e := range s.runs {
			start, n := e.block*uint64(a.size), min(e.size, size)
			if all := uint64(len(a.b)); start > all || n > all-start {
				return
			}
			if n == 0 || !yield(a.b[start:start+n]) {
				return
			}
			size -= n
		}
	}
}

// attr returns the data of an extended attribute, up to limit bytes.
func (a *apfs) attr(v *apfsVolume, t *apfsAttr, limit int) []byte {
	if t.inline {
		return t.data
	}
	var out []byte
	for b := range a.content(v, t.stream, min(t.size, uint64(limit))) {
		out = append(out, b...)
	}
	return out
}
