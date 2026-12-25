//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2014 and 2013, the authors of uefi-firmware-parser. Under the MIT license, in LICENSE.
//
// This file translates uefi_firmware/pfs.py of uefi-firmware-parser 1.16. See
// uefi.go.

package uefi

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

var (
	pfhMagic = []byte("$PFH")
	pfsMagic = []byte("PFS.HDR.")
)

// guidPFSVolumes is FIRMWARE_VOLUMES of PFS_GUIDS.
const guidPFSVolumes = "7ec6c2b0-3fe3-42a0-a316-22dd0517c1e8"

// pfHeader is PFHeader. data has at least 32 bytes.
type pfHeader struct {
	data    []byte
	regions []object
}

func (h *pfHeader) size() int { return len(h.data) }

func (h *pfHeader) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	const (
		entries   = 0xDC
		entrySize = 20
	)
	off := field(h.data, 8, 4)
	for i := range field(h.data, 20, 4) {
		entry := from(h.data, entries+i*entrySize)
		if err := unpack(entry, entrySize); err != nil {
			return false, err
		}
		size := field(entry, 4, 4)
		data := span(h.data, off, off+size)
		off += size
		// PFRegion, whose process is one more call.
		p.frames++
		r, err := p.newAutoRaw(data)
		p.frames--
		if err != nil {
			return false, err
		}
		if r.obj != nil {
			h.regions = append(h.regions, r.obj)
		} else {
			h.regions = append(h.regions, newRaw(data))
		}
	}
	return true, nil
}

func (h *pfHeader) dump(d *dumper, dir string, _ int) error {
	if err := d.write(join(dir, "pfheader.pfh"), h.data); err != nil {
		return err
	}
	for i, r := range h.regions {
		if err := dumpIndexed(d, r, join(dir, "pfheader"), i); err != nil {
			return err
		}
	}
	return nil
}

// pfs is PFSFile, an update of Dell.
type pfs struct {
	data     []byte
	valid    bool
	declared int
	sections []*pfsSection
}

func newPFS(data []byte) (*pfs, error) {
	f := &pfs{data: data}
	if len(data) < 32 {
		return f, nil
	}
	f.declared = field(data, 12, 4)
	if !bytes.HasPrefix(data, pfsMagic) {
		return f, nil
	}
	footer := from(data, f.declared+16)
	if err := unpack(footer, 16); err != nil {
		return nil, err
	}
	f.valid = bytes.Equal(footer[8:16], []byte("PFS.FTR."))
	return f, nil
}

// size is the size of the header, which does not count the 32 bytes of the
// header and of the footer.
func (f *pfs) size() int { return f.declared }

func (f *pfs) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	if !f.valid {
		return false, nil
	}
	for data := span(f.data, 16, -16); ; {
		s, err := p.newPFSSection(data)
		if err != nil {
			return false, err
		}
		f.sections = append(f.sections, s)
		data = from(data, s.size)
		if len(data) < 64 {
			return true, nil
		}
	}
}

func (f *pfs) dump(d *dumper, dir string, _ int) error {
	if err := d.write(join(dir, "pfsobject.pfs"), f.data); err != nil {
		return err
	}
	for _, s := range f.sections {
		if err := s.dump(d, join(dir, "pfsobject")); err != nil {
			return err
		}
	}
	return nil
}

// pfsHeader is HEADER_SIZE.
const pfsHeader = 0x48

// pfsSection is PFSSection.
type pfsSection struct {
	uuid    string
	size    int
	data    []byte
	tails   [3][]byte // rsa1, pmim and rsa2
	objects []object
}

func (p *parser) newPFSSection(data []byte) (*pfsSection, error) {
	if err := p.enter(0); err != nil {
		return nil, err
	}
	defer p.leave()
	// The last field that the program reads ends here.
	if err := unpack(data, 0x38); err != nil {
		return nil, err
	}
	s := &pfsSection{uuid: sguid(data[:16])}
	off := pfsHeader
	n := field(data, 0x28, 4)
	s.data = span(data, off, off+n)
	off += n
	for i := range s.tails {
		n := field(data, 0x2C+i*4, 4)
		s.tails[i] = span(data, off, off+n)
		off += n
	}
	s.size = off
	switch {
	case bytes.HasPrefix(s.data, pfsMagic):
		part, err := p.newPFSPart(s.data)
		if err != nil {
			return nil, err
		}
		if part != nil {
			s.objects = append(s.objects, part)
		}
	case s.uuid == guidPFSVolumes:
		volumes, ok, err := p.discoverVolumes(s.data)
		if err != nil {
			return nil, err
		}
		if ok {
			s.objects = volumes
		}
	default:
		r, err := p.newAutoRaw(s.data)
		if err != nil {
			return nil, err
		}
		s.objects = append(s.objects, r)
	}
	return s, nil
}

func (s *pfsSection) dump(d *dumper, dir string) error {
	name := join(dir, s.uuid)
	if err := d.write(name+".data", s.data); err != nil {
		return err
	}
	for i, ext := range []string{".rsa1", ".pmim", ".rsa2"} {
		if len(s.tails[i]) > 0 {
			if err := d.write(name+ext, s.tails[i]); err != nil {
				return err
			}
		}
	}
	return dumpAll(d, s.objects, join(dir, "section-"+s.uuid))
}

func dumpAll(d *dumper, objs []object, dir string) error {
	for _, o := range objs {
		if err := o.dump(d, dir, 0); err != nil {
			return err
		}
	}
	return nil
}

// pfsPart is PFSPartitionedSection, a section whose data is in parts.
type pfsPart struct {
	uuid    string
	data    []byte
	volumes []object
}

// newPFSPart returns nil when the program drops the object.
func (p *parser) newPFSPart(data []byte) (*pfsPart, error) {
	if err := p.enter(0); err != nil {
		return nil, err
	}
	defer p.leave()
	const dataOffset = 0x248
	part := &pfsPart{uuid: sguid(span(data, 0, 16))}
	for off := 16; off < len(data)-16; {
		if err := p.use(objectWork); err != nil {
			return nil, err
		}
		h := from(data, off)
		if len(h) < pfsHeader {
			return nil, nil
		}
		n := field(h, 0x28, 4)
		off += pfsHeader
		part.data = append(part.data, span(data, off+dataOffset, off+n)...)
		for i := range 3 {
			off += int(binary.LittleEndian.Uint32(h[0x2C+i*4:]))
		}
		off += n
	}
	volumes, ok, err := p.discoverVolumes(part.data)
	if err != nil || !ok {
		return nil, err
	}
	part.volumes = volumes
	return part, nil
}

func (s *pfsPart) size() int { return len(s.data) }

func (s *pfsPart) dump(d *dumper, dir string, _ int) error {
	if err := d.write(join(dir, s.uuid+".data"), s.data); err != nil {
		return err
	}
	return dumpAll(d, s.volumes, join(dir, "section-"+s.uuid))
}

// discoverVolumes is _discover_volumes: it reads the volumes that follow each
// other at the start of data, and reports false when one is not valid.
func (p *parser) discoverVolumes(data []byte) ([]object, bool, error) {
	if err := p.enter(0); err != nil {
		return nil, false, err
	}
	defer p.leave()
	var out []object
	for off := 0; off < len(data); {
		v := newVolume(data[off:], fmt.Sprintf("0x%x", off))
		if !v.valid {
			break
		}
		if ok, err := v.process(p); err != nil || !ok {
			return nil, false, err
		}
		out = append(out, v)
		off += v.size()
	}
	return out, true, nil
}
