// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rar13.rs and src/rar13/volumes.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/bits"

	"github.com/xo/magic/compress/rar/internal/crypto"
	"github.com/xo/magic/compress/rar/internal/unpack"
)

// addVolume13 reads the headers of a volume of RAR 1.3.
func (r *Reader) addVolume13(set *volumeSet, i int, vol Volume, off int64) error {
	s := source{r: vol.R, sfx: off, size: vol.Size - off}
	v, err := s.parse13()
	if err != nil {
		return err
	}
	if i == 0 {
		r.Solid = v.flags&main13Solid != 0
		r.Locked = v.flags&main13Lock != 0
		r.Volume = v.flags&main13Volume != 0
		if r.Volume {
			r.VolumeNumber = -1
		}
		if v.flags&main13Comment != 0 {
			r.comment = v.readComment
		}
	}
	r.Truncated = r.Truncated || v.cut
	r.More = false
	for j, h := range v.files {
		f := r.file13(vol.R, h)
		bad := splitFault(j, len(v.files), h.splitBefore(), h.splitAfter(), false)
		f.err = bad
		set.add(f, h.splitBefore(), h.splitAfter(), func(first *File) error {
			if bad != nil {
				return bad
			}
			c, ok := first.coder.(*coder13)
			if !ok {
				return fault(ErrVolume, "the volumes have different formats")
			}
			return c.join(h)
		})
		// The headers do not say that a volume follows, but the file does.
		r.More = r.More || h.splitAfter()
	}
	return nil
}

// file13 makes the entry of a file header.
func (r *Reader) file13(src io.ReaderAt, h *file13) *File {
	f := &File{
		FileHeader: FileHeader{
			Name:         h.name,
			HostOS:       HostMSDOS,
			Attributes:   uint64(h.attr),
			Dir:          h.dir(),
			Modified:     dosTime(h.mtime),
			UnpackedSize: int64(h.unpacked),
			PackedSize:   int64(h.packed),
			Method:       Method(h.method),
			Solid:        r.Solid,
			Encrypted:    h.encrypted(),
		},
		parts: []part{{r: src, off: h.off, size: int64(h.packed)}},
		coder: &coder13{r: r, first: h, last: h},
	}
	f.setLegacyName()
	return f
}

// readComment decodes the comment of the archive. A packed one is encrypted
// with a key that never changes.
func (v *volume13) readComment() ([]byte, error) {
	s, err := comment13(v.extra)
	if err != nil {
		return nil, err
	}
	if v.flags&main13PackComment == 0 {
		return []byte(s), nil
	}
	if len(s) < 2 {
		return nil, fault(ErrFormat, "the comment is too small")
	}
	b := []byte(s)
	size := int64(binary.LittleEndian.Uint16(b))
	d := new(unpack.Decoder15)
	d.Reset(crypto.NewReader(bytes.NewReader(b[2:]), crypto.NewRAR13Comment()), unpack.Params{Size: size})
	data, err := io.ReadAll(d)
	if err != nil {
		return nil, decodeError(err)
	}
	return data, nil
}

// coder13 decodes a file of RAR 1.3.
type coder13 struct {
	r           *Reader
	first, last *file13
}

// join adds the header of the next part.
func (c *coder13) join(h *file13) error {
	switch {
	case h.name != c.first.name:
		return fault(ErrFormat, "the name of a file changes between volumes")
	case h.method != c.first.method || h.version != c.first.version:
		return fault(ErrFormat, "the compression of a file changes between volumes")
	case h.encrypted() != c.first.encrypted():
		return fault(ErrFormat, "the encryption of a file changes between volumes")
	}
	c.last = h
	return nil
}

func (c *coder13) coded() bool   { return !c.first.stored() && !c.first.dir() }
func (c *coder13) chained() bool { return c.r.Solid }

// fault13 gives an error of the data of the file. RAR 1.3 has no check of the
// password, so a fault in encrypted data can be a wrong password.
func (c *coder13) fault13(err error) error {
	if err != nil && c.first.encrypted() && ownError(err) {
		return ErrWrongPassword
	}
	return err
}

// open starts the file.
func (c *coder13) open(f *File, s *session) (*stream, error) {
	h := c.first
	if h.dir() {
		return emptyStream(), nil
	}
	size := int64(h.unpacked)
	sum := new(sum13)
	st := &stream{sums: []io.Writer{sum}}
	check := func() error {
		if c.last.unpacked != h.unpacked {
			return c.fault13(fault(ErrFormat, "the size of a file changes between volumes"))
		}
		if uint16(*sum) != c.last.sum {
			return c.fault13(fault(ErrChecksum, "the checksum does not match"))
		}
		return nil
	}
	if h.encrypted() && c.r.opts.Password == "" {
		if size != 0 || h.sum != 0 || len(f.parts) > 1 {
			return nil, fault(ErrPassword, "the file is encrypted")
		}
		// Nothing is in the file, so it needs no password.
		st.src = bytes.NewReader(nil)
		st.end = func(int64, error) error { return nil }
		return st, nil
	}
	// The parts of a file are one stream for the cipher.
	var src io.Reader = &packed{parts: f.parts}
	if h.encrypted() {
		src = crypto.NewReader(src, crypto.NewRAR13([]byte(c.r.opts.Password)))
	}
	if h.stored() {
		var total int64
		for _, p := range f.parts {
			total += p.size
		}
		if total != size {
			return nil, c.fault13(fault(ErrFormat, "the size of a stored file does not match"))
		}
		st.src = src
		st.end = func(_ int64, err error) error {
			if err != nil {
				return c.fault13(decodeError(err))
			}
			return check()
		}
		return st, nil
	}
	d, _ := s.unpacker(15).(*unpack.Decoder15)
	d.Reset(src, unpack.Params{Size: size, Solid: c.r.Solid})
	st.src = d
	st.end = func(_ int64, err error) error {
		if err != nil {
			return c.fault13(decodeError(err))
		}
		if err = check(); err != nil {
			// The next file of a solid archive starts where the data ends.
			d.RunOn()
		}
		return err
	}
	return st, nil
}

// sum13 is the checksum of RAR 1.3.
type sum13 uint16

func (s *sum13) Write(p []byte) (int, error) {
	v := uint16(*s)
	for _, c := range p {
		v = bits.RotateLeft16(v+uint16(c), 1)
	}
	*s = sum13(v)
	return len(p), nil
}
