// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rar50.rs, src/rar50/extract.rs and
// src/rar50/volumes.rs of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"bytes"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"slices"

	"github.com/xo/magic/compress/rar/internal/blake2sp"
	"github.com/xo/magic/compress/rar/internal/codec"
)

// addVolume50 reads the headers of a volume of RAR 5 or RAR 7.
func (r *Reader) addVolume50(set *volumeSet, i int, vol Volume, off int64) error {
	p := parser50{source: source{r: vol.R, sfx: off, size: vol.Size - off}, opts: &r.opts, cache: &r.cache}
	v, err := p.parse()
	if err != nil {
		return err
	}
	if r.opts.Password != "" {
		for _, f := range slices.Concat(v.files, v.services) {
			// The keys of the quick open record are not needed.
			if f.kind == head50Service && f.name == "QO" {
				continue
			}
			if err := checkCrypt50(f); err != nil {
				return err
			}
		}
	}
	if i == 0 {
		r.Solid = v.flags&main50Solid != 0
		r.Locked = v.flags&main50Locked != 0
		r.Volume = v.flags&main50Volume != 0
		r.RecoveryOffset = v.recovery
		r.Name, r.Created = v.name, v.created
		r.VolumeNumber = volumeNumber(v.number)
		r.setOrigin50(v)
		set.number, set.numbered = v.number, true
	} else {
		set.number++
		if v.numbered && v.number != set.number {
			return fault(ErrVolume, "the volume is not the next one")
		}
	}
	r.Encrypted = r.Encrypted || v.encrypted
	r.Truncated = r.Truncated || v.cut
	r.More = v.nextVolume
	comments := make([]func() ([]byte, error), len(v.files))
	for j, s := range v.services {
		if s.name != "CMT" {
			continue
		}
		if n := v.fileOf[j]; n > 0 {
			if comments[n-1] == nil {
				comments[n-1] = r.comment50([]part{{r: vol.R, off: s.off, size: s.size}}, s)
			}
			continue
		}
		if r.comment == nil && len(set.files) == 0 {
			r.comment = r.comment50([]part{{r: vol.R, off: s.off, size: s.size}}, s)
		}
	}
	done := r.addServices50(set, vol.R, v, 0, 0)
	r.trail50(set, v, 0)
	for j, h := range v.files {
		f := r.file50(vol.R, h)
		f.comment = comments[j]
		bad := splitFault(j, len(v.files), h.splitBefore(), h.splitAfter(), h.dir())
		if f.err == nil {
			f.err = bad
		}
		set.add(f, h.splitBefore(), h.splitAfter(), func(first *File) error {
			if bad != nil {
				return bad
			}
			c, ok := first.coder.(*coder50)
			if !ok {
				return fault(ErrVolume, "the volumes have different formats")
			}
			return c.join(first, h)
		})
		done = r.addServices50(set, vol.R, v, done, j+1)
		r.trail50(set, v, j+1)
	}
	return nil
}

// file50 makes the entry of a file header.
func (r *Reader) file50(src io.ReaderAt, h *file50) *File {
	f := &File{
		FileHeader: FileHeader{
			Name:       h.name,
			Attributes: h.attr,
			Dir:        h.dir(),
			Modified:   h.times[0],
			Created:    h.times[1],
			Accessed:   h.times[2],
			PackedSize: h.size,
			CRC32:      h.crc,
			HasCRC32:   h.hasCRC(),
			Method:     Method(h.info >> 7 & 7),
			Solid:      h.solid(),
			Encrypted:  h.crypt != nil,
			Version:    h.version,
			Owner:      h.owner,
		},
		parts: []part{{r: src, off: h.off, size: h.size}},
	}
	c := &coder50{r: r, first: h, last: h}
	if h.sizeKnown() {
		c.known = h
	}
	f.coder = c
	f.UnpackedSize = h.declared()
	if f.UnpackedSize == codec.UnknownSize {
		f.UnpackedSize = -1
	}
	if h.hasHash && h.hashType == 0 && len(h.hash) == blake2sp.Size {
		f.BLAKE2sp = bytes.Clone(h.hash)
	}
	if name := decodeName50(h.name); name != h.name {
		f.Name, f.RawName = name, h.name
	}
	switch h.host {
	case 0:
		f.HostOS = HostWindows
	case 1:
		f.HostOS = HostUnix
	}
	if !h.stored() {
		f.Dictionary, _, _ = h.dictionary()
	}
	if h.hasRedir {
		f.Linkname = decodeName50(h.target)
		f.LinkDir = h.redirFlag&1 != 0
		switch h.redir {
		case 1:
			f.Link = LinkSymlink
		case 2:
			f.Link = LinkWinSymlink
		case 3:
			f.Link = LinkJunction
		case 4:
			f.Link = LinkHard
		case 5:
			f.Link = LinkCopy
		}
	}
	return f
}

// declared gives the size of the file, or codec.UnknownSize.
func (h *file50) declared() int64 {
	if !h.sizeKnown() || h.unpacked > math.MaxInt64 {
		return codec.UnknownSize
	}
	return int64(h.unpacked)
}

// comment50 gives a function that reads the comment of a service header. RAR
// does not check its checksum.
func (r *Reader) comment50(parts []part, h *file50) func() ([]byte, error) {
	return func() ([]byte, error) {
		plain := *h
		plain.fileFlags &^= file50CRC32 | file50Directory
		plain.hasHash = false
		c := &coder50{r: r, first: &plain, last: &plain}
		f := &File{r: r, parts: parts, coder: c}
		st, err := c.open(f, new(session))
		if err != nil {
			return nil, err
		}
		return io.ReadAll(st)
	}
}

// coder50 decodes a file of RAR 5 or RAR 7.
type coder50 struct {
	r *Reader
	// first and last are the headers of the first and the last part. The last
	// one has the checksums.
	first, last *file50
	// known is the first header that holds the size, or nil.
	known *file50
	// hashChanged tells that only the last header has a hash.
	hashChanged bool
}

// join adds the header of the next part.
func (c *coder50) join(f *File, h *file50) error {
	if !c.last.sizeKnown() && h.sizeKnown() {
		f.UnpackedSize = h.declared()
	}
	if h.sizeKnown() {
		if c.known != nil && c.known.unpacked != h.unpacked {
			return fault(ErrFormat, "the size of a file changes between volumes")
		}
		if c.known == nil {
			c.known = h
		}
	}
	if h.info != c.first.info {
		return fault(ErrFormat, "the compression of a file changes between volumes")
	}
	if (h.crypt != nil) != (c.first.crypt != nil) {
		return fault(ErrFormat, "the encryption of a file changes between volumes")
	}
	c.hashChanged = h.hasHash && h.hashType == 0 && !c.first.hasHash
	c.last = h
	f.CRC32, f.HasCRC32 = h.crc, h.hasCRC()
	f.BLAKE2sp = nil
	if h.hasHash && h.hashType == 0 && len(h.hash) == blake2sp.Size {
		f.BLAKE2sp = bytes.Clone(h.hash)
	}
	return nil
}

// size gives the size that the file must have. A file with an unknown size
// has it in the header of its last part. As in rars, the field counts there
// even if the header says that the size is unknown.
func (c *coder50) size() int64 {
	h := c.last
	if c.first.sizeKnown() {
		h = c.first
	}
	return int64(min(h.unpacked, math.MaxInt64))
}

func (c *coder50) coded() bool   { return !c.first.stored() && !c.first.dir() }
func (c *coder50) chained() bool { return c.first.solid() }

// open starts the file.
func (c *coder50) open(f *File, s *session) (*stream, error) {
	if c.first.dir() {
		return &stream{src: bytes.NewReader(nil), end: func(int64, error) error { return nil }}, nil
	}
	var keys *keys50
	var total int64
	for _, p := range f.parts {
		total += p.size
	}
	var src io.Reader = &packed{parts: f.parts}
	if c.first.crypt != nil {
		if len(f.parts) == 1 && total%16 != 0 {
			return nil, fault(ErrFormat, "the encrypted data does not end with a whole block")
		}
		var err error
		if keys, err = c.r.fileKeys(c.first); err != nil {
			return nil, err
		}
		src = keys.reader(src, c.first.crypt.iv)
	}
	sums := newSums50(c.last)
	st := &stream{sums: sums.writers}
	size := c.size()
	unsized := !c.first.sizeKnown() && len(f.parts) > 1
	// rars hashes a smaller file after it is decoded, with the last header.
	sums.changed = c.hashChanged && (c.first.stored() || unsized || size > codec.BufferedSize)
	if c.first.stored() {
		if size > total || c.first.crypt == nil && size != total {
			return nil, fault(ErrFormat, "the size of a stored file does not match")
		}
		st.src = io.LimitReader(src, size)
		st.end = func(n int64, err error) error {
			if err != nil {
				return err
			}
			if n != size {
				return fault(ErrFormat, "the size of a stored file does not match")
			}
			return c.verify(sums, keys)
		}
		return st, nil
	}
	if size == 0 && total == 0 && len(f.parts) == 1 {
		st.src = bytes.NewReader(nil)
		st.end = func(int64, error) error { return c.verify(sums, keys) }
		return st, nil
	}
	dict, v7, err := c.first.dictionary()
	if err != nil {
		return nil, err
	}
	if limit := c.r.opts.MaxDictionary; limit > 0 && dict > limit {
		return nil, fault(ErrUnsupported, "the dictionary is over the limit of the options")
	}
	if s.d50 == nil {
		s.d50 = new(codec.Decoder50)
	}
	d := s.d50
	params := codec.Params50{Size: size, Dict: dict, V7: v7, Solid: c.first.solid()}
	if unsized {
		// The size of the last part is compared with what the stream gives.
		params.Size = codec.UnknownSize
	}
	if err := d.Reset(src, params); err != nil {
		return nil, decodeError(err)
	}
	st.src = d
	st.end = func(n int64, err error) error {
		err = c.checkCoded(d, n, err, size, unsized, sums, keys)
		if err != nil && !c.r.Solid && !c.first.solid() {
			// A file that failed leaves nothing to the next one.
			s.d50 = nil
		}
		return err
	}
	return st, nil
}

// checkCoded checks a compressed file after its stream ended.
func (c *coder50) checkCoded(d *codec.Decoder50, n int64, err error, size int64, unsized bool, sums *sums50, keys *keys50) error {
	if err != nil {
		return decodeError(err)
	}
	if unsized && n != size {
		return fault(ErrCorrupt, "the size of the file does not match")
	}
	err = c.verify(sums, keys)
	if d.EndedEarly() && !unsized && (err != nil || !c.last.hasCRC() && !c.last.hasHash) {
		return decodeError(codec.ErrTruncated)
	}
	return err
}

// sums50 holds the checksums of a file.
type sums50 struct {
	crc     hash.Hash32 // nil if the hash takes its place.
	hash    *blake2sp.Hash
	writers []io.Writer
	changed bool // Only the last header has a hash.
}

// newSums50 makes the checksums that the header needs. A BLAKE2sp hash takes
// the place of a CRC32.
func newSums50(h *file50) *sums50 {
	s := new(sums50)
	hashed := h.hasHash && h.hashType == 0 && len(h.hash) == blake2sp.Size
	if hashed {
		s.hash = blake2sp.New()
		s.writers = append(s.writers, s.hash)
	}
	if h.hasCRC() && !hashed {
		s.crc = crc32.NewIEEE()
		s.writers = append(s.writers, s.crc)
	}
	return s
}

// verify compares the checksums with those of the last header.
func (c *coder50) verify(s *sums50, keys *keys50) error {
	h := c.last
	if s.changed {
		return fault(ErrFormat, "the hash of a file changes between volumes")
	}
	mac := h.usesMAC()
	if s.crc != nil {
		sum := s.crc.Sum32()
		if mac {
			if keys == nil {
				return errNoKeys
			}
			sum = keys.MACCRC32(sum)
		}
		if sum != h.crc {
			return fault(ErrChecksum, "the CRC32 does not match")
		}
	}
	if !h.hasHash || h.hashType != 0 {
		return nil
	}
	if s.hash == nil {
		return fault(ErrFormat, "the hash of a file has the wrong size")
	}
	sum := s.hash.Sum(nil)
	if mac {
		if keys == nil {
			return errNoKeys
		}
		mac := keys.MACHash([blake2sp.Size]byte(sum))
		sum = mac[:]
	}
	if !bytes.Equal(sum, h.hash) {
		return fault(ErrChecksum, "the BLAKE2sp hash does not match")
	}
	return nil
}

var errNoKeys = fault(ErrFormat, "a checksum with a key is in a file that is not encrypted")
