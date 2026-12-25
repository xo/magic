//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2014 and 2013, the authors of uefi-firmware-parser. Under the MIT license, in LICENSE.
//
// This file translates uefi_firmware/flash.py of uefi-firmware-parser 1.16.
// See uefi.go.

package uefi

import "bytes"

// flash is FlashDescriptor, a flash image of Intel.
type flash struct {
	data    []byte
	valid   bool
	regions []*region
}

// newFlash is the constructor. The image is not valid when it has no magic.
func newFlash(data []byte) *flash {
	return &flash{data: data, valid: len(data) >= 20 && bytes.Equal(data[16:20], []byte("\x5A\xA5\xF0\x0F"))}
}

func (f *flash) size() int { return len(f.data) }

// process cuts the image in four regions. The table of the regions holds the
// first and the last page of 4096 bytes of each.
func (f *flash) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	table := from(f.data, field(span(f.data, 20, 36), 2, 1)*16)
	table = table[:min(len(table), 20)]
	for i, name := range []string{"bios", "me", "gbe", "pdr"} {
		first, last := field(table, 4+i*4, 2), field(table, 6+i*4, 2)
		r := &region{name: name}
		if last != 0 {
			r.data = span(f.data, first*0x1000, (last+1)*0x1000)
		}
		if err := r.process(p); err != nil {
			return false, err
		}
		f.regions = append(f.regions, r)
	}
	return true, nil
}

func (f *flash) dump(d *dumper, dir string, _ int) error {
	if err := d.write(join(dir, "flash.fd"), f.data); err != nil {
		return err
	}
	dir = join(dir, "regions")
	for _, r := range f.regions {
		if err := r.dump(d, dir); err != nil {
			return err
		}
	}
	return nil
}

// region is FlashRegion.
type region struct {
	name     string
	data     []byte
	sections []processor
}

func (r *region) process(p *parser) error {
	if err := p.enter(0); err != nil {
		return err
	}
	defer p.leave()
	switch r.name {
	case "bios":
		for data := r.data; ; {
			at, err := p.searchVolumes(data, 1)
			if err != nil {
				return err
			}
			if len(at) == 0 {
				break
			}
			v := newVolume(from(data, at[0]-40), "0")
			if !v.valid {
				data = data[at[0]+8:]
				continue
			}
			if v.size() == 0 {
				return errLimit
			}
			r.sections = append(r.sections, v)
			data = from(data, at[0]-40+v.size())
		}
	case "me":
		if me := newMEContainer(r.data); me.valid {
			r.sections = append(r.sections, me)
		}
	}
	for _, s := range r.sections {
		if _, err := s.process(p); err != nil {
			return err
		}
	}
	return nil
}

func (r *region) dump(d *dumper, dir string) error {
	name := join(dir, "region-"+r.name)
	if err := d.write(name+".fd", r.data); err != nil {
		return err
	}
	for _, s := range r.sections {
		if err := s.dump(d, name, 0); err != nil {
			return err
		}
	}
	return nil
}
