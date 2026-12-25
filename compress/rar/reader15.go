// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rar15_40.rs, src/rar15_40/extract.rs and
// src/rar15_40/volumes.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"bytes"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/xo/magic/compress/rar/internal/crypto"
	"github.com/xo/magic/compress/rar/internal/unpack"
)

// maxLinkTarget is the size of the longest target of a symbolic link that RAR
// 1.5 to 4 keeps as the data of a file.
const maxLinkTarget = 64 << 10

// addVolume15 reads the headers of a volume of RAR 1.5 to 4.
func (r *Reader) addVolume15(set *volumeSet, i int, vol Volume, off int64) error {
	p := parser15{source: source{r: vol.R, sfx: off, size: vol.Size - off}, opts: &r.opts, cache: &r.cache}
	v, err := p.parse()
	if err != nil {
		return err
	}
	if i == 0 {
		r.Solid = v.flags&main15Solid != 0
		r.Locked = v.flags&main15Lock != 0
		r.Volume = v.flags&main15Volume != 0
		r.Encrypted = p.encrypted
		r.RecoveryOffset = v.recovery
		switch {
		case v.numbered:
			r.VolumeNumber = int(v.number)
		case r.Volume && v.flags&main15FirstVolume == 0:
			r.VolumeNumber = -1
		}
		r.Format = v.format()
		r.setOrigin15(v)
		switch {
		case v.comment != nil:
			r.comment = v.comment.read
		case v.service != nil:
			r.comment = r.service15(vol.R, v.service)
		}
	} else {
		r.Format = max(r.Format, v.format())
		// The number is one more than the one of the volume before.
		if v.numbered && set.numbered && v.number != uint16(set.number)+1 {
			return fault(ErrVolume, "the volume is not the next one")
		}
	}
	set.numbered, set.number = v.numbered, uint64(v.number)
	r.Truncated = r.Truncated || v.cut
	r.More = v.flags&main15Volume != 0 && v.nextVolume
	done := r.addServices15(set, vol.R, v, 0, 0)
	r.trail15(set, vol.R, v, 0)
	for j, h := range v.files {
		f := r.file15(vol.R, h)
		bad := splitFault(j, len(v.files), h.splitBefore(), h.splitAfter(), h.dir())
		f.err = bad
		set.add(f, h.splitBefore(), h.splitAfter(), func(first *File) error {
			if bad != nil {
				return bad
			}
			c, ok := first.coder.(*coder15)
			if !ok {
				return fault(ErrVolume, "the volumes have different formats")
			}
			return c.join(first, h)
		})
		done = r.addServices15(set, vol.R, v, done, j+1)
		r.trail15(set, vol.R, v, j+1)
	}
	return nil
}

// splitFault checks the place of a part of a file among the n files of its
// volume. A file that goes on is the last one, and the first one of the next
// volume.
func splitFault(i, n int, before, after, dir bool) error {
	switch {
	case !before && !after:
		return nil
	case after && i != n-1, before && i != 0:
		return fault(ErrFormat, "another file is between the parts of a file")
	case dir:
		return fault(ErrFormat, "a folder has parts in several volumes")
	}
	return nil
}

// format gives the oldest version that reads the volume.
func (v *volume15) format() Format {
	version := byte(15)
	if v.flags&main15Password != 0 || v.service != nil {
		version = 29
	}
	for _, f := range v.files {
		version = max(version, f.version)
		if f.flags&file15ExtTime != 0 {
			version = max(version, 29)
		}
	}
	switch {
	case version >= 29:
		return RAR29
	case version >= 20:
		return RAR20
	}
	return RAR15
}

// file15 makes the entry of a file header.
func (r *Reader) file15(src io.ReaderAt, h *file15) *File {
	f := &File{
		FileHeader: FileHeader{
			Name:         h.name,
			Attributes:   uint64(h.attr),
			Dir:          h.dir(),
			UnpackedSize: h.declared(),
			PackedSize:   int64(h.packed),
			CRC32:        h.crc,
			HasCRC32:     true,
			Solid:        h.solid(),
			Encrypted:    h.encrypted(),
			HostOS:       host15(h.host),
		},
		parts: []part{{r: src, off: h.off, size: int64(h.packed)}},
	}
	f.setLegacyName()
	if i := strings.LastIndexByte(f.Name, ';'); i >= 0 && h.flags&file15Version != 0 {
		// The number of an old copy is only in the name.
		if n, err := strconv.ParseUint(f.Name[i+1:], 10, 64); err == nil {
			f.Version = n
		}
	}
	if h.method > 0x30 {
		f.Method = Method(h.method - 0x30)
		f.Dictionary = h.dictionary()
	}
	times := h.times15()
	f.Modified, f.Created, f.Accessed = times[0], times[1], times[2]
	if h.link() {
		f.Link = LinkSymlink
	}
	c := &coder15{r: r, first: h, last: h}
	if h.sizeKnown() {
		c.known = h
	}
	f.coder = c
	return f
}

// setLegacyName puts slashes in the place of the backslashes in the name.
func (f *File) setLegacyName() {
	name := bytes.ReplaceAll([]byte(f.Name), []byte{'\\'}, []byte{'/'})
	if string(name) != f.Name {
		f.RawName, f.Name = f.Name, string(name)
	}
}

func host15(host byte) HostOS {
	switch host {
	case 0:
		return HostMSDOS
	case 1:
		return HostOS2
	case 2:
		return HostWindows
	case 3:
		return HostUnix
	case 4:
		return HostMacOS
	case 5:
		return HostBeOS
	}
	return HostUnknown
}

// declared gives the size of the file, or -1.
func (f *file15) declared() int64 {
	if !f.sizeKnown() || f.unpacked > math.MaxInt64 {
		return -1
	}
	return int64(f.unpacked)
}

// link tells whether the data of the file is the target of a symbolic link.
func (f *file15) link() bool {
	return f.host == 3 && f.attr&^0o7777 == 0o120000 && !f.dir()
}

// service15 gives a function that reads the comment of RAR 3.
func (r *Reader) service15(src io.ReaderAt, h *file15) func() ([]byte, error) {
	return func() ([]byte, error) {
		c := &coder15{r: r, first: h, last: h, known: h, alone: true}
		f := &File{r: r, parts: []part{{r: src, off: h.off, size: int64(h.packed)}}, coder: c}
		st, err := c.open(f, new(session))
		if err != nil {
			return nil, err
		}
		return io.ReadAll(st)
	}
}

// read decodes a comment of RAR 1.5 to 2.9.
func (c *comment15) read() ([]byte, error) {
	var data []byte
	if c.method == 0x30 {
		if len(c.packed) != c.size {
			return nil, fault(ErrFormat, "the size of the comment does not match")
		}
		data = c.packed
	} else {
		if c.version != 15 && c.version != 20 && c.version != 26 {
			return nil, fault(ErrUnsupported, "the version of the compression of the comment")
		}
		src := new(decoders).unpacker(c.version)
		src.Reset(bytes.NewReader(c.packed), unpack.Params{Size: int64(c.size)})
		var err error
		if data, err = io.ReadAll(src); err != nil {
			return nil, decodeError(err)
		}
	}
	if uint16(crc32.ChecksumIEEE(data)) != c.sum {
		return nil, fault(ErrChecksum, "the checksum of the comment does not match")
	}
	return bytes.Clone(data), nil
}

// coder15 decodes a file of RAR 1.5 to 4.
type coder15 struct {
	r *Reader
	// first and last are the headers of the first and the last part. The last
	// one has the checksum.
	first, last *file15
	// known is the first header that holds the size, or nil.
	known *file15
	alone bool // The file does not need the files before it.
}

// join adds the header of the next part.
func (c *coder15) join(f *File, h *file15) error {
	if h.sizeKnown() {
		if c.known != nil && c.known.unpacked != h.unpacked {
			return fault(ErrFormat, "the size of a file changes between volumes")
		}
		if c.known == nil {
			c.known = h
			f.UnpackedSize = h.declared()
		}
	}
	switch {
	case h.method != c.first.method || h.version != c.first.version:
		return fault(ErrFormat, "the compression of a file changes between volumes")
	case h.encrypted() != c.first.encrypted():
		return fault(ErrFormat, "the encryption of a file changes between volumes")
	case h.encrypted() && h.version >= 29 && !sameSalt(h.salt, c.first.salt):
		return fault(ErrFormat, "the salt of a file changes between volumes")
	}
	c.last = h
	f.CRC32 = h.crc
	return nil
}

func sameSalt(a, b *[8]byte) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (c *coder15) coded() bool { return !c.first.stored() && !c.first.dir() }

// chained tells whether the file goes on from the file before it. Before RAR
// 2.0, the flag of the file means nothing.
func (c *coder15) chained() bool {
	return !c.alone && c.r.Solid && (c.first.version < 20 || c.first.solid())
}

// fault15 gives an error of the data of the file. RAR 1.5 to 4 has no check of
// the password, so a fault in encrypted data can be a wrong password.
func (c *coder15) fault15(err error) error {
	if err != nil && c.first.encrypted() && (errors.Is(err, ErrFormat) || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrChecksum)) {
		return ErrWrongPassword
	}
	return err
}

// plain gives the packed data of the file, decrypted.
func (c *coder15) plain(f *File, total int64) (io.Reader, error) {
	src := &packed{parts: f.parts}
	h := c.first
	if !h.encrypted() {
		return src, nil
	}
	if c.r.opts.Password == "" {
		return nil, fault(ErrPassword, "the file is encrypted")
	}
	if (h.version == 20 || h.version == 26 || h.version >= 29) && len(f.parts) == 1 && total%16 != 0 {
		return nil, ErrWrongPassword
	}
	cipher, err := crypto.NewLegacy(h.version, []byte(c.r.opts.Password), h.salt, &c.r.cache)
	if err != nil {
		return nil, cryptError(err)
	}
	return crypto.NewReader(src, cipher), nil
}

// open starts the file.
func (c *coder15) open(f *File, s *session) (*stream, error) {
	h := c.first
	if h.dir() {
		return emptyStream(), nil
	}
	var total int64
	for _, p := range f.parts {
		total += p.size
	}
	size := c.last.unpacked
	if h.sizeKnown() {
		size = h.unpacked
	}
	if size > math.MaxInt64 {
		return nil, c.fault15(fault(ErrFormat, "the size of a file is too large"))
	}
	alone := len(f.parts) == 1
	sum := crc32.NewIEEE()
	st := &stream{sums: []io.Writer{sum}}
	check := func() error {
		if sum.Sum32() != c.last.crc {
			return c.fault15(fault(ErrChecksum, "the CRC32 does not match"))
		}
		return nil
	}
	var link *linkCheck
	if h.link() {
		link = new(linkCheck)
		st.sums = append(st.sums, link)
	}
	finish := func(n int64, err error) error {
		if err != nil || link == nil {
			return err
		}
		return link.check(n)
	}
	if size == 0 && alone && (h.encrypted() && c.r.opts.Password == "" && h.crc == 0 || !h.stored() && total == 0) {
		// Nothing is in the file, so it needs no password.
		st.src = bytes.NewReader(nil)
		st.end = func(n int64, _ error) error { return finish(n, check()) }
		return st, nil
	}
	if h.stored() {
		if err := c.storedSize(int64(size), total, alone); err != nil {
			return nil, err
		}
		src, err := c.plain(f, total)
		if err != nil {
			return nil, err
		}
		st.src = io.LimitReader(src, int64(size))
		st.end = func(n int64, err error) error {
			if err == nil && n != int64(size) {
				err = fault(ErrFormat, "the size of a stored file does not match")
			}
			if err != nil {
				return c.fault15(decodeError(err))
			}
			return finish(n, check())
		}
		return st, nil
	}
	d := s.unpacker(h.version)
	if d == nil {
		return nil, fault(ErrUnsupported, "the version of the compression")
	}
	src, err := c.plain(f, total)
	if err != nil {
		if !c.chained() {
			// The files after this one start with an empty state, as in rars.
			s.old = nil
		}
		return nil, err
	}
	// RAR 2.9 streams end with a marker, so the size of a file in volumes is
	// only compared.
	unsized := !h.sizeKnown() && !alone && h.version >= 29
	params := unpack.Params{
		Size:      int64(size),
		Solid:     c.chained(),
		Encrypted: h.encrypted(),
		Fits: func(crc uint32, n int64) bool {
			return crc == c.last.crc && (!unsized || n == int64(size))
		},
	}
	if unsized {
		params.Size = unpack.UnknownSize
	}
	if c.r.opts.VM {
		if s.vm == nil {
			s.vm = unpack.NewVMBudget()
		}
		params.VM = s.vm
	}
	d.Reset(src, params)
	st.src = d
	st.end = func(n int64, err error) error {
		switch {
		case err != nil:
			err = c.fault15(decodeError(err))
		case unsized && n != int64(size):
			err = fault(ErrCorrupt, "the size of the file does not match")
		default:
			err = check()
		}
		return finish(n, err)
	}
	return st, nil
}

// storedSize compares the sizes of a stored file.
func (c *coder15) storedSize(size, total int64, alone bool) error {
	h := c.first
	bad := false
	switch {
	case !h.encrypted():
		bad = size != total
	case !alone && h.version >= 20:
		bad = (size+15)&^15 != total
	case !alone:
		bad = size != total
	default:
		bad = size > total
	}
	if bad {
		return c.fault15(fault(ErrFormat, "the size of a stored file does not match"))
	}
	return nil
}

// emptyStream is the data of a folder.
func emptyStream() *stream {
	return &stream{src: bytes.NewReader(nil), end: func(int64, error) error { return nil }}
}

// linkCheck looks for a zero byte in the target of a link.
type linkCheck struct{ zero bool }

func (l *linkCheck) Write(p []byte) (int, error) {
	l.zero = l.zero || bytes.IndexByte(p, 0) >= 0
	return len(p), nil
}

func (l *linkCheck) check(n int64) error {
	switch {
	case n == 0:
		return fault(ErrLink, "the target is empty")
	case n > maxLinkTarget:
		return fault(ErrLink, "the target is longer than 64 KiB")
	case l.zero:
		return fault(ErrLink, "the target holds a zero byte")
	}
	return nil
}
