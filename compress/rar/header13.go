// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rar13.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"encoding/binary"
	"strings"
)

// The flags of the main header of RAR 1.3.
const (
	main13Volume      = 0x01
	main13Comment     = 0x02
	main13Lock        = 0x04
	main13Solid       = 0x08
	main13PackComment = 0x10
)

// The flags of a file header of RAR 1.3.
const (
	file13SplitBefore = 0x01
	file13SplitAfter  = 0x02
	file13Password    = 0x04
	file13Comment     = 0x08
)

const (
	main13Size = 7  // The main header without its comment.
	file13Size = 21 // A file header without its name.
)

// file13 is a file header of RAR 1.3.
type file13 struct {
	packed, unpacked uint32
	sum              uint16
	mtime            uint32
	attr             byte
	flags            byte
	version          byte
	method           byte
	name             string
	extra            []byte
	off              int64 // Where the data starts in the file.
}

func (f *file13) splitBefore() bool { return f.flags&file13SplitBefore != 0 }
func (f *file13) splitAfter() bool  { return f.flags&file13SplitAfter != 0 }
func (f *file13) encrypted() bool   { return f.flags&file13Password != 0 }
func (f *file13) dir() bool         { return f.attr&0x10 != 0 }
func (f *file13) stored() bool      { return f.method == 0 }

// volume13 is one volume of RAR 1.3.
type volume13 struct {
	flags byte
	extra []byte // The comment.
	files []*file13
	cut   bool
}

// parse13 reads the headers of a volume of RAR 1.3. The format has no end
// header and no checksums of its headers.
func (s *source) parse13() (*volume13, error) {
	if s.size < main13Size {
		return nil, errShort
	}
	head, err := s.read(0, main13Size)
	if err != nil {
		return nil, err
	}
	size := int64(binary.LittleEndian.Uint16(head[4:]))
	if size < main13Size {
		return nil, fault(ErrFormat, "the main header is too small")
	}
	if size > s.size {
		return nil, errShort
	}
	v := &volume13{flags: head[6]}
	if v.extra, err = s.read(main13Size, size-main13Size); err != nil {
		return nil, err
	}
	pos := size
	for pos+file13Size <= s.size {
		head, err := s.read(pos, file13Size)
		if err != nil {
			return nil, err
		}
		size := int64(binary.LittleEndian.Uint16(head[10:]))
		name := int64(head[19])
		if size < file13Size+name {
			return nil, fault(ErrFormat, "a file header is too small for its name")
		}
		if size > s.size-pos {
			return nil, errShort
		}
		if head, err = s.read(pos, size); err != nil {
			return nil, err
		}
		f := &file13{
			packed:   binary.LittleEndian.Uint32(head),
			unpacked: binary.LittleEndian.Uint32(head[4:]),
			sum:      binary.LittleEndian.Uint16(head[8:]),
			mtime:    binary.LittleEndian.Uint32(head[12:]),
			attr:     head[16],
			flags:    head[17],
			version:  head[18],
			method:   head[20],
			extra:    head[file13Size+name:],
			off:      s.sfx + pos + size,
		}
		f.name, _, _ = strings.Cut(string(head[file13Size:file13Size+name]), "\x00")
		pos += size + int64(f.packed)
		if pos > s.size {
			return nil, errShort
		}
		v.files = append(v.files, f)
	}
	v.cut = pos < s.size
	return v, nil
}

// comment13 gives the comment that a header holds after its size.
func comment13(extra []byte) (string, error) {
	if len(extra) < 2 {
		return "", errShort
	}
	n := int(binary.LittleEndian.Uint16(extra))
	if len(extra) < 2+n {
		return "", errShort
	}
	return string(extra[2 : 2+n]), nil
}
