// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// The files of this package translate parts of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

// Package rar reads and writes RAR archives, in every version of the format
// from RAR 1.3 to RAR 7. It is a port of rars, a RAR library in Rust.
//
// NewReader reads the list of files of an archive, and File.Open reads one of
// them. NewVolumeReader does the same for an archive in several volumes.
//
// The files of a solid archive continue one another. To read one, the reader
// decodes the files before it. Read the files in the order of Reader.Files,
// each to its end, so that nothing is decoded twice.
//
// NewWriter and NewVolumeWriter write an archive. To change an archive, write a
// new one, and take the files that stay from the old one with Writer.Copy.
//
// RAR is not a format of libmagic, so the package does not register with
// github.com/xo/magic/compress (D61).
package rar

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/xo/magic/compress/rar/internal/codec"
	"github.com/xo/magic/compress/rar/internal/unpack"
)

// The errors of this package. An error of a function wraps one of them with
// the fault, except an error of the reader of the caller.
var (
	// ErrFormat reports data that is not a RAR archive, or a header that the
	// format does not allow.
	ErrFormat = errors.New("rar: invalid archive")
	// ErrUnsupported reports an archive that needs a feature that the package
	// does not have.
	ErrUnsupported = errors.New("rar: unsupported feature")
	// ErrCorrupt reports the packed data of a file that does not decode.
	ErrCorrupt = errors.New("rar: corrupt file")
	// ErrChecksum reports a file whose data does not match its checksum.
	ErrChecksum = errors.New("rar: checksum error")
	// ErrPassword reports an archive or a file that needs a password.
	ErrPassword = errors.New("rar: password required")
	// ErrWrongPassword reports a password that does not fit.
	ErrWrongPassword = errors.New("rar: wrong password")
	// ErrVolume reports a volume that is missing, or is not the next one.
	ErrVolume = errors.New("rar: missing volume")
	// ErrLink reports a symbolic link whose target no system can hold.
	ErrLink = errors.New("rar: invalid link target")
)

// Format is a version of the archive format.
type Format uint8

// The formats. RAR 7 is RAR 5 with larger dictionaries, so Reader.Format gives
// RAR50 for both.
const (
	RAR13 Format = iota + 1 // RAR 1.3 and 1.4
	RAR15                   // RAR 1.5
	RAR20                   // RAR 2.0
	RAR29                   // RAR 2.9 to 4.x
	RAR50                   // RAR 5.0
	RAR70                   // RAR 7.0
)

// HostOS is the system that made an archive entry.
type HostOS uint8

// The systems.
const (
	HostUnknown HostOS = iota
	HostMSDOS
	HostOS2
	HostWindows
	HostUnix
	HostMacOS
	HostBeOS
)

// LinkKind is the kind of an entry that has no data of its own, but points to
// another file.
type LinkKind uint8

// The kinds of link.
const (
	LinkNone       LinkKind = iota
	LinkSymlink             // A symbolic link of Unix.
	LinkWinSymlink          // A symbolic link of Windows.
	LinkJunction            // A junction of Windows.
	LinkHard                // A hard link to an earlier file.
	LinkCopy                // A copy of an earlier file.
)

// Method is the level that a file was packed with. 0 is stored.
type Method uint8

// FileHeader describes one entry of an archive.
type FileHeader struct {
	// Name is the name as the archive holds it, with a slash between its
	// parts. It can be absolute, or hold "..". Make sure that it is safe, for
	// example with filepath.IsLocal, before you create a file with it.
	Name string
	// RawName is the name with the bytes that the archive holds, if they
	// differ from Name. RAR 1.3 to 4 can keep a name in the code page of the
	// system that made the archive, with a backslash between its parts. RAR 5
	// marks a name of Unix that is not UTF-8. A Writer ignores RawName. It
	// writes the bytes of Name in RAR 1.3 to 4. From RAR 1.5 on, a name that is
	// not ASCII comes in Unicode too, as rar does it.
	RawName string
	// Link is the kind of link, and Linkname its target. RAR 1.5 to 4 keep the
	// target of a symbolic link as the data of the file, so Linkname is then
	// empty and Open gives the target.
	Link     LinkKind
	Linkname string
	// LinkDir tells that the target of the link is a directory. Only RAR 5
	// holds it.
	LinkDir bool
	// Comment is the comment of the file, for a Writer. A Reader leaves it
	// empty. File.ReadComment gives it.
	Comment string
	// Store tells a Writer to keep the file as it is, without packing. It suits
	// files that are packed already. A solid archive of RAR 1.3 or 1.5 cannot
	// have one. A Reader leaves it false.
	Store bool
	// SolidStart tells a Writer to start a new stream at this file, if the
	// archive is solid. To read a file, a reader then unpacks only the files
	// after the last start. It needs RAR 2.0. A Reader leaves it false.
	SolidStart bool

	HostOS HostOS
	// Attributes holds the mode of Unix, or the attributes of Windows, as
	// HostOS tells.
	Attributes uint64
	Dir        bool
	// Owner is the owner of the file under Unix, or nil. RAR 2.0 and later
	// hold it. Do not set it for a symbolic link in RAR 2.9 to 4.x, unless you
	// need it. When rar -ow extracts such a link, the target gets mode 0777.
	Owner *Owner
	// ACL is the access control list of NTFS, for a Writer. A Reader leaves it
	// empty. File.ReadACL gives it.
	ACL []byte

	// Modified is the time of the last change. RAR 5 holds the times to the
	// nanosecond, and RAR 2.9 to 4.x to 100 ns. The formats before that hold
	// only Modified, to two seconds, and so does a file of RAR 2.9 to 4.x with a
	// comment. All formats before RAR 5 keep the time of the local time zone.
	Modified time.Time
	Created  time.Time
	Accessed time.Time

	// UnpackedSize is -1 when the archive does not hold it.
	UnpackedSize int64
	PackedSize   int64
	// CRC32 is the checksum of the data, or of its MAC when the archive is
	// encrypted that way. HasCRC32 tells whether the archive holds one.
	CRC32    uint32
	HasCRC32 bool
	// BLAKE2sp is the hash of the data, or nil.
	BLAKE2sp []byte

	Method     Method
	Dictionary int64
	Solid      bool
	Encrypted  bool
	// Version is the number of an old copy of a file, as rar -ver keeps it,
	// or 0. Name then ends with a semicolon and the number. A Writer adds them
	// to a Name that does not have them.
	Version uint64
}

// Mode gives the permission and the type bits of the entry.
func (h *FileHeader) Mode() fs.FileMode {
	var mode fs.FileMode
	if h.HostOS == HostUnix || h.HostOS == HostBeOS {
		a := h.Attributes
		mode = fs.FileMode(a & 0o777)
		switch a & 0o170000 {
		case 0o040000:
			mode |= fs.ModeDir
		case 0o120000:
			mode |= fs.ModeSymlink
		case 0o010000:
			mode |= fs.ModeNamedPipe
		case 0o140000:
			mode |= fs.ModeSocket
		case 0o060000:
			mode |= fs.ModeDevice
		case 0o020000:
			mode |= fs.ModeDevice | fs.ModeCharDevice
		}
		if a&0o4000 != 0 {
			mode |= fs.ModeSetuid
		}
		if a&0o2000 != 0 {
			mode |= fs.ModeSetgid
		}
		if a&0o1000 != 0 {
			mode |= fs.ModeSticky
		}
	} else {
		mode = 0o666
		if h.Dir {
			mode = 0o777
		}
		if h.Attributes&1 != 0 {
			mode &^= 0o222
		}
	}
	if h.Dir {
		mode |= fs.ModeDir
	}
	if h.Link == LinkSymlink || h.Link == LinkWinSymlink || h.Link == LinkJunction {
		mode |= fs.ModeSymlink
	}
	return mode
}

// FileInfo gives the entry as an fs.FileInfo.
func (h *FileHeader) FileInfo() fs.FileInfo {
	return headerInfo{h}
}

type headerInfo struct{ h *FileHeader }

func (i headerInfo) Name() string       { return path.Base(strings.TrimSuffix(i.h.Name, "/")) }
func (i headerInfo) Size() int64        { return max(i.h.UnpackedSize, 0) }
func (i headerInfo) Mode() fs.FileMode  { return i.h.Mode() }
func (i headerInfo) ModTime() time.Time { return i.h.Modified }
func (i headerInfo) IsDir() bool        { return i.h.Dir }
func (i headerInfo) Sys() any           { return i.h }

// faultError is a fault under one of the errors of the package.
type faultError struct {
	kind error
	text string
	err  error // The cause, or nil.
}

func (e *faultError) Error() string {
	s := e.kind.Error()
	if e.text != "" {
		s += ": " + e.text
	}
	if e.err != nil {
		s += ": " + e.err.Error()
	}
	return s
}

func (e *faultError) Unwrap() []error {
	if e.err == nil {
		return []error{e.kind}
	}
	return []error{e.kind, e.err}
}

// fault makes an error of the kind.
func fault(kind error, text string) error {
	return &faultError{kind: kind, text: text}
}

// decodeError puts a fault of a decoder under ErrCorrupt, and keeps an error of
// the reader of the caller.
func decodeError(err error) error {
	switch {
	case errors.Is(err, codec.ErrCorrupt):
		return &faultError{kind: ErrCorrupt, err: err}
	case errors.Is(err, unpack.ErrVMProgram):
		return &faultError{kind: ErrUnsupported, err: err}
	}
	return err
}
