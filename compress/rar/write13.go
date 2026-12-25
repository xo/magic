// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates src/rar13/write.rs and src/rar13/producer.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: it locks archives (D75).

package rar

import (
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"

	"github.com/xo/magic/compress/rar/internal/crypto"
	"github.com/xo/magic/compress/rar/internal/pack"
)

// Values of the headers that only the writer needs.
const (
	main13Always = 0x80
	file13Solid  = 0x10
	version13    = 2
)

// archive13 writes an archive of RAR 1.3.
type archive13 struct {
	*Writer
	packed *spool // What the current member packed to.
	open   bool   // The current member has data in packed.
	cipher *crypto.Writer
	emit   func(e *entry, method byte, data io.ReaderAt, size int64) error
}

// write13 packs the files, and writes the archive.
func (w *Writer) write13() (err error) {
	a := &archive13{Writer: w, packed: &spool{s: w.store}}
	defer func() {
		if e := a.packed.Close(); err == nil {
			err = e
		}
	}()
	packer, err := w.newPacker()
	if err != nil {
		return err
	}
	a.emit = a.writeMember
	if w.volumes != nil {
		if len(w.entries) == 0 {
			return fault(ErrOption, "an archive in volumes needs a file")
		}
		a.emit = a.writeVolumes
		return packer.pack(a, nil, nil)
	}
	head, err := a.mainHeader(0)
	if err != nil {
		return err
	}
	if _, err := a.out.Write(head); err != nil {
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	return packer.pack(a, nil, nil)
}

// mainHeader gives the signature and the main header, with the comment, and
// with the name of the program that made the archive.
func (a *archive13) mainHeader(flags byte) ([]byte, error) {
	flags |= main13Always
	var extra []byte
	if a.opts.Comment != "" {
		flags |= main13Comment | main13PackComment
		text := []byte(a.opts.Comment)
		data, err := pack.Comment(pack.RAR14, text)
		if err != nil {
			return nil, err
		}
		if err := crypto.NewRAR13Comment().Encrypt(data); err != nil {
			return nil, err
		}
		if len(text) > math.MaxUint16 || len(data)+2 > math.MaxUint16 {
			return nil, errComment13
		}
		extra = binary.LittleEndian.AppendUint16(extra, uint16(len(data)+2))
		extra = binary.LittleEndian.AppendUint16(extra, uint16(len(text)))
		extra = append(extra, data...)
	}
	if a.solid {
		flags |= main13Solid
	}
	if a.opts.Lock {
		flags |= main13Lock
	}
	extra = append(extra, producerName...)
	extra = binary.LittleEndian.AppendUint16(extra, uint16(len(producer)))
	extra = append(extra, producer...)
	extra = binary.LittleEndian.AppendUint32(extra, crc32.ChecksumIEEE([]byte(producer)))
	size := main13Size + len(extra)
	if size > math.MaxUint16 {
		return nil, errComment13
	}
	b := binary.LittleEndian.AppendUint16([]byte(sig13), uint16(size))
	return append(append(b, flags), extra...), nil
}

var errComment13 = fault(ErrOption, "the comment is too long for the format")

// fileHeader gives a file header.
func (a *archive13) fileHeader(e *entry, method, flags byte, packed int64, sum uint16) ([]byte, error) {
	if packed > math.MaxUint32 {
		return nil, errLarge15
	}
	var extra []byte
	size, version := e.size, byte(version13)
	_, attr := e.attributes15(RAR13)
	if e.copied != nil {
		k := e.copied.k13
		attr, extra = uint32(k.attr), k.extra
		flags |= k.flags &^ (file13SplitBefore | file13SplitAfter | file13Solid | file13Password)
		if e.raw() {
			size, version = int64(k.unpacked), k.version
			flags |= k.flags & file13Password
		}
	}
	if e.Comment != "" {
		flags |= file13Comment
		extra = append(binary.LittleEndian.AppendUint16(nil, uint16(len(e.Comment))), e.Comment...)
	}
	if a.solid {
		flags |= file13Solid
	}
	if !e.raw() && a.sealed(e) {
		flags |= file13Password
	}
	length := file13Size + len(e.name) + len(extra)
	if length > math.MaxUint16 {
		return nil, errComment13
	}
	b := binary.LittleEndian.AppendUint32(make([]byte, 0, length), uint32(packed))
	b = binary.LittleEndian.AppendUint32(b, uint32(size))
	b = binary.LittleEndian.AppendUint16(b, sum)
	b = binary.LittleEndian.AppendUint16(b, uint16(length))
	b = binary.LittleEndian.AppendUint32(b, e.mtime)
	b = append(b, byte(attr), flags, version, byte(len(e.name)), method)
	return append(append(b, e.name...), extra...), nil
}

// begin starts the data of a member.
func (a *archive13) begin(e *entry) {
	a.packed.truncate(0)
	a.open = true
	a.cipher = nil
	if a.sealed(e) {
		a.cipher = crypto.NewWriter(a.packed, crypto.NewRAR13([]byte(a.opts.Password)))
	}
}

// Write takes the packed data of a member.
func (a *archive13) Write(i int, b []byte) error {
	if !a.open {
		a.begin(a.entries[i])
	}
	var err error
	if a.cipher != nil {
		_, err = a.cipher.Write(b)
	} else {
		_, err = a.packed.Write(b)
	}
	return err
}

// Close takes the end of a member.
func (a *archive13) Close(i int, r pack.Result) error {
	e := a.entries[i]
	if e.raw() {
		k := e.copied.k13
		return a.emit(e, k.method, e.copied.f.packedData(), e.copied.size)
	}
	if r.Store && !a.sealed(e) {
		a.open = false
		return a.emit(e, r.Method, io.NewSectionReader(a.input, e.off, e.size), e.size)
	}
	if r.Store || !a.open {
		a.begin(e)
	}
	a.open = false
	if r.Store {
		if err := a.input.writeTo(a.cipher, e.off, e.size); err != nil {
			return err
		}
	}
	if a.cipher != nil {
		if err := a.cipher.Close(); err != nil {
			return err
		}
	}
	return a.emit(e, r.Method, a.packed, a.packed.size)
}

// writeMember writes a member to an archive in one piece.
func (a *archive13) writeMember(e *entry, method byte, data io.ReaderAt, size int64) error {
	b, err := a.fileHeader(e, method, 0, size, uint16(e.sum13))
	if err != nil {
		return err
	}
	if _, err := a.out.Write(b); err != nil {
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	_, err = io.Copy(a.out, io.NewSectionReader(data, 0, size))
	return err //nolint:wrapcheck // the error of the reader, as it is
}

// writeVolumes cuts the member into volumes. Each one repeats the main header.
func (a *archive13) writeVolumes(e *entry, method byte, data io.ReaderAt, size int64) error {
	head, err := a.mainHeader(main13Volume)
	if err != nil {
		return err
	}
	b, err := a.fileHeader(e, method, 0, 0, 0)
	if err != nil {
		return err
	}
	for number, at := 0, int64(0); number == 0 || at < size; number++ {
		room := a.volumeSize(number) - int64(len(head)+len(b))
		if room <= 0 {
			return errSmallVolume
		}
		n := min(room, size-at)
		part := io.NewSectionReader(data, at, n)
		// The last part has the checksum of the file, and the others that of
		// their data.
		flags, sum := byte(0), e.sum13
		if at > 0 {
			flags |= file13SplitBefore
		}
		if at+n < size {
			flags |= file13SplitAfter
			sum = 0
			if _, err := io.Copy(&sum, part); err != nil {
				return err //nolint:wrapcheck // the error of the reader, as it is
			}
			if _, err := part.Seek(0, io.SeekStart); err != nil {
				return err //nolint:wrapcheck // a seek to the start does not fail
			}
		}
		b, err := a.fileHeader(e, method, flags, n, uint16(sum))
		if err != nil {
			return err
		}
		if err := a.writeVolume(number, append(head[:len(head):len(head)], b...), part); err != nil {
			return err
		}
		at += n
	}
	return nil
}

func (a *archive13) writeVolume(number int, head []byte, part io.Reader) (err error) {
	out, err := a.volumes(number)
	if err != nil {
		return err
	}
	defer func() {
		if e := out.Close(); err == nil {
			err = e
		}
	}()
	if _, err := out.Write(head); err != nil {
		return err //nolint:wrapcheck // the error of the reader or the output, as it is
	}
	_, err = io.Copy(out, part)
	return err //nolint:wrapcheck // the error of the reader, as it is
}
