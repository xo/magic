package diff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xo/magic/compress/rar"
	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// rarEntry is one entry of an archive that TestWalkRAR writes.
type rarEntry struct {
	name string
	data []byte
	attr uint64 // the mode of Unix, or 0
	link rar.LinkKind
	to   string
	dir  bool
}

// TestWalkRAR writes RAR archives with compress/rar, of each format and with
// each option that changes how an archive is read. For each one, and for
// copies with bytes changed or cut, the walker gives the files that binwalk-ng
// writes, and extracts nothing when binwalk-ng fails.
func TestWalkRAR(t *testing.T) {
	t.Parallel()
	const headers = 4 // the copies of each archive with a header changed
	bw := oracle.OpenBinwalk(t)
	rng := rand.New(rand.NewPCG(0x726172, 0x77616c6b))
	noise := make([]byte, 9000)
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	text := bytes.Repeat([]byte("The walker reads what binwalk-ng reads.\n"), 900)
	code := make([]byte, 40000)
	for i := range code {
		if code[i] = byte(i >> 3 * 7); i%11 == 0 {
			code[i] = 0xe8
		}
	}

	plain := []rarEntry{
		{name: "a.txt", data: text},
		{name: "empty", data: nil},
		{name: "noise.bin", data: noise},
		{name: "again.txt", data: text},
		{name: "code.bin", data: code},
	}
	tree := []rarEntry{
		{name: "dir", dir: true, attr: 0o40755},
		{name: "dir/run.sh", data: []byte("#!/bin/sh\n"), attr: 0o100755},
		{name: "no/entry/of/its/folder.txt", data: text, attr: 0o100644},
		{name: "none", dir: true, attr: 0o40700},
	}
	one := func(names ...string) []rarEntry {
		var es []rarEntry
		for _, n := range names {
			es = append(es, rarEntry{name: n, data: []byte("the data of a file"), attr: 0o100644})
		}
		return es
	}
	type archive struct {
		name    string
		entries []rarEntry
		opts    rar.WriterOptions
		rename  string // the name that takes the place of the last one
	}
	var archives, rename []archive
	for _, f := range []struct {
		name   string
		format rar.Format
	}{{"13", rar.RAR13}, {"15", rar.RAR15}, {"20", rar.RAR20}, {"29", rar.RAR29}, {"50", rar.RAR50}, {"70", rar.RAR70}} {
		add := func(name string, entries []rarEntry, opts rar.WriterOptions) {
			opts.Format = f.format
			archives = append(archives, archive{name: f.name + " " + name, entries: entries, opts: opts})
		}
		add("plain", plain, rar.WriterOptions{Level: 3})
		add("best", plain, rar.WriterOptions{Level: 5})
		add("stored", plain, rar.WriterOptions{Store: true})
		add("solid", plain, rar.WriterOptions{Level: 3, Solid: true})
		add("comment", plain[:2], rar.WriterOptions{Comment: "a comment"})
		add("password", plain[:3], rar.WriterOptions{Password: "secret"})
		add("password empty", plain[1:2], rar.WriterOptions{Password: "secret"})
		add("tree", tree, rar.WriterOptions{})
		add("only folder", tree[:1], rar.WriterOptions{})
		add("only empty", plain[1:2], rar.WriterOptions{})
		add("twice", one("x", "x"), rar.WriterOptions{})
		add("under a file", one("x", "x/y"), rar.WriterOptions{})
		for _, name := range []string{"../../up", "/abs/dir", "a/../../b", "./c//d", "file/", "a/b/..", `w\in\dows`, `..\up`, "a\x00b", "a//"} {
			// The Writer refuses these names, so they replace another one.
			rename = append(rename, archive{name: fmt.Sprintf("%s name %q", f.name, name), entries: one("first", strings.Repeat("N", len(name))), opts: rar.WriterOptions{Format: f.format}, rename: name})
		}
		add("unicode", one("ünï/cødé ☃", "日本.txt"), rar.WriterOptions{})
		add("not utf-8", one("a\xff\xffb", "c\xe2\x82"), rar.WriterOptions{})
		add("long", one(string(bytes.Repeat([]byte("n"), 256))), rar.WriterOptions{})
		add("longest", one(string(bytes.Repeat([]byte("n"), 255))), rar.WriterOptions{})
		if f.format >= rar.RAR20 {
			add("recovery", plain, rar.WriterOptions{Recovery: 10})
		}
		if f.format >= rar.RAR15 {
			add("symlink", append(one("target"), rarEntry{name: "link", link: rar.LinkSymlink, to: "target", attr: 0o120777}), rar.WriterOptions{})
			add("only symlink", []rarEntry{{name: "link", link: rar.LinkSymlink, to: "../..", attr: 0o120777}}, rar.WriterOptions{})
		}
		if f.format >= rar.RAR29 {
			add("headers", plain[:2], rar.WriterOptions{Password: "secret", EncryptHeaders: true})
		}
		if f.format >= rar.RAR50 {
			add("hard link", append(one("target"), rarEntry{name: "hard", link: rar.LinkHard, to: "target"},
				rarEntry{name: "copy", link: rar.LinkCopy, to: "target"}, rarEntry{name: "last", data: noise}), rar.WriterOptions{})
			add("solid links", append(slices.Clone(plain), rarEntry{name: "hard", link: rar.LinkHard, to: "a.txt"},
				rarEntry{name: "last.txt", data: text}), rar.WriterOptions{Solid: true})
			add("hash", plain, rar.WriterOptions{BLAKE2sp: true, QuickOpen: true, Name: "x.rar"})
		}
	}

	var inputs []corpus.Input
	skipped := 0
	for _, a := range append(archives, rename...) {
		vols, err := writeRAR(a.entries, a.opts)
		if err != nil {
			// The format cannot hold the entry, such as a long name.
			t.Logf("%s: %v", a.name, err)
			skipped++
			continue
		}
		if a.rename != "" && !renameRAR(vols[0], a.entries[1].name, a.rename) {
			t.Errorf("%s: expected a header with the name", a.name)
		}
		inputs = append(inputs, corpus.Input{Name: a.name, Data: vols[0]})
		// Bytes after the archive are not a part of it.
		if len(vols[0]) < 8 {
			t.Fatalf("%s: expected an archive, got: %d bytes", a.name, len(vols[0]))
		}
		inputs = append(inputs, corpus.Input{Name: a.name + " and more", Data: append(slices.Clone(noise[:777]), append(slices.Clone(vols[0]), noise...)...)})
	}
	for _, f := range []rar.Format{rar.RAR13, rar.RAR15, rar.RAR20, rar.RAR29, rar.RAR50} {
		vols, err := writeRAR(plain[2:3], rar.WriterOptions{Format: f, VolumeSize: 5000})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for i, b := range vols {
			inputs = append(inputs, corpus.Input{Name: fmt.Sprintf("volume %d of format %d", i, f), Data: b})
		}
	}
	for _, in := range slices.Clone(inputs) {
		// Copies with one byte of a header changed, and its checksum correct.
		for i := range headers {
			b := slices.Clone(in.Data)
			for range 100 {
				at := rng.IntN(min(len(b), 4096))
				if editRAR(b, at, func() { b[at] ^= byte(1 + rng.IntN(255)) }) {
					break
				}
			}
			inputs = append(inputs, corpus.Input{Name: fmt.Sprintf("%s~header%d", in.Name, i), Data: b})
		}
		for i := range 4 {
			b := slices.Clone(in.Data)
			for range 1 + rng.IntN(3) {
				b[rng.IntN(len(b))] = byte(rng.Uint32())
			}
			inputs = append(inputs, corpus.Input{Name: fmt.Sprintf("%s~%d", in.Name, i), Data: b})
		}
		for range 2 {
			n := rng.IntN(len(in.Data))
			inputs = append(inputs, corpus.Input{Name: fmt.Sprintf("%s[:%d]", in.Name, n), Data: in.Data[:n:n]})
		}
	}

	dir := t.TempDir()
	differ, short := 0, 0
	for i, in := range inputs {
		msg := extractCompare(bw, dir, i, in, []string{"rar"})
		switch {
		case msg == "":
		case strings.Contains(msg, "expected [],") && endsEarly(in.Data):
			short++
		default:
			if differ++; differ <= 20 {
				t.Error(msg)
			}
		}
	}
	t.Logf("%d archives, %d not written, %d inputs, %d differ, %d differ for a wrong size", len(archives)+len(rename), skipped, len(inputs), differ, short)
}

// endsEarly reports whether an archive of RAR 2.0 holds a file with fewer
// bytes than its header says, and the right checksum. compress/rar reads such
// a file, as rars 0.13.6 does. The rars of binwalk-ng, 0.13.4, fails.
func endsEarly(b []byte) bool {
	ar, err := rar.NewReader(bytes.NewReader(b), int64(len(b)), nil)
	if err != nil || ar.Format != rar.RAR20 {
		return false
	}
	early := false
	for _, f := range ar.Files {
		r, err := f.Open()
		if err != nil {
			return false
		}
		n, err := io.Copy(io.Discard, r)
		_ = r.Close()
		if err != nil {
			return false
		}
		early = early || !f.Dir && n < f.UnpackedSize
	}
	return early
}

// writeRAR writes the volumes of an archive that holds the entries.
func writeRAR(entries []rarEntry, opts rar.WriterOptions) ([][]byte, error) {
	var bufs []*bytes.Buffer
	create := func(int) (io.WriteCloser, error) {
		bufs = append(bufs, new(bytes.Buffer))
		return nopCloser{bufs[len(bufs)-1]}, nil
	}
	var w *rar.Writer
	var err error
	if opts.VolumeSize > 0 {
		w, err = rar.NewVolumeWriter(create, &opts)
	} else {
		var one io.WriteCloser
		if one, err = create(0); err == nil {
			w, err = rar.NewWriter(one, &opts)
		}
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		h := &rar.FileHeader{Name: e.name, Dir: e.dir, Link: e.link, Linkname: e.to, Modified: time.Unix(1_700_000_000, 0)}
		if e.attr != 0 && opts.Format >= rar.RAR15 {
			h.HostOS, h.Attributes = rar.HostUnix, e.attr
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			_ = w.Close()
			return nil, err
		}
		if len(e.data) > 0 {
			if _, err := f.Write(e.data); err != nil {
				return nil, err
			}
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	vols := make([][]byte, len(bufs))
	for i, b := range bufs {
		vols[i] = b.Bytes()
	}
	return vols, nil
}

// renameRAR changes the name of an entry of the archive b to one of the same
// length.
func renameRAR(b []byte, from, to string) bool {
	at := bytes.Index(b, []byte(from))
	if at < 0 {
		return false
	}
	return editRAR(b, at, func() { copy(b[at:at+len(from)], to) })
}

// editRAR runs edit, which changes the byte at at of the archive b, and
// corrects the checksum of the header that holds the byte. It reports whether
// a header holds it. RAR 1.3 has no checksum of a header.
func editRAR(b []byte, at int, edit func()) bool {
	if bytes.HasPrefix(b, []byte("RE~^")) {
		edit()
		return true
	}
	for start := at - 1; start > 6 && start > at-1024; start-- {
		if start+8 > len(b) {
			continue
		}
		// RAR 1.5 to 4: CRC16, type, flags and size.
		if n := int(binary.LittleEndian.Uint16(b[start+5:])); at >= start+2 && n > at-start && start+n <= len(b) {
			head := b[start+2 : start+n]
			if uint16(crc32.ChecksumIEEE(head)) == binary.LittleEndian.Uint16(b[start:]) {
				edit()
				binary.LittleEndian.PutUint16(b[start:], uint16(crc32.ChecksumIEEE(head)))
				return true
			}
		}
		// RAR 5: CRC32, and the size as a number of 7 bits a byte.
		size, w := binary.Uvarint(b[start+4:])
		if end := start + 4 + w + int(size); w > 0 && size < 4096 && at >= start+4 && at < end && end <= len(b) {
			head := b[start+4 : end]
			if crc32.ChecksumIEEE(head) == binary.LittleEndian.Uint32(b[start:]) {
				edit()
				binary.LittleEndian.PutUint32(b[start:], crc32.ChecksumIEEE(head))
				return true
			}
		}
	}
	return false
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
