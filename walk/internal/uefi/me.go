//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2012 to 2014, the authors of me.py. Under the license in LICENSE.me.
//
// This file is an altered version of that software. It translates
// uefi_firmware/me.py of uefi-firmware-parser 1.16, which is under the MIT
// license in LICENSE, to Go. See uefi.go.

package uefi

import (
	"bytes"
	"fmt"
	"strings"
)

var (
	meHeader        = []byte("\x20\x20\x80\x0F\x40\x00\x00\x24")
	meManifestMagic = []byte("\x04\x00\x00\x00\xA1\x00\x00\x00")
)

// The compressions of a module.
const (
	meStored  = 0
	meHuffman = 1
	meLZMA    = 2
)

// meData is the data of one module.
type meData struct {
	name        string
	compression int
	data        []byte
}

// dump is dump_module. The program has no decoder of the Huffman codes.
func (m *meData) dump(d *dumper, dir string) error {
	name := join(dir, m.name) + ".module"
	switch m.compression {
	case meStored:
		return d.write(name, m.data)
	case meLZMA:
		if err := d.write(name+".lzma", m.data); err != nil {
			return err
		}
		data, err := d.decode(m.data, algLZMA)
		if err != nil || data == nil {
			return err
		}
		return d.write(name, data)
	}
	return nil
}

// The sizes of the headers of the modules, MeModuleHeader1Type and
// MeModuleHeader2Type.
const (
	meModule1 = 0x50
	meModule2 = 0x60
)

// meManifest is MeManifestHeader.
type meManifest struct {
	whole     []byte
	data      []byte // the data after the header
	container int    // the offset of the partition in its container
	header    int    // the size of the header
	modules   []meData
	name      string // the name of the partition
	// table and codes are the table and the data of the modules with
	// Huffman codes.
	hasTable     bool
	table, codes []byte
}

// newMEManifest is the constructor. The caller checks the magic.
func newMEManifest(data []byte, container int) *meManifest {
	m := &meManifest{whole: data, container: container, header: field(data, 4, 4)*4 + 12}
	m.data = from(data, m.header)
	m.name = text(chars(data, 0x284, 12))
	return m
}

func (m *meManifest) size() int { return len(m.whole) }

func (*meManifest) noIndex() {}

func (m *meManifest) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	var second bool
	switch string(chars(m.whole, 0x1C, 4)) {
	case "$MN2":
		second = true
	case "$MAN":
	default:
		return false, nil
	}
	off, table := 0, 0
	for range field(m.whole, 0x20, 4) {
		if err := p.use(objectWork); err != nil {
			return false, err
		}
		h := from(m.data, off)
		if second {
			mod := meData{name: text(chars(h, 4, 16)), compression: field(h, 0x50, 4) >> 4 & 7}
			at := field(h, 0x38, 4)
			start := at - off - m.header
			mod.data = span(h, start, start+field(h, 0x40, 4))
			if mod.compression == meHuffman {
				table = at
			}
			m.modules = append(m.modules, mod)
			off += meModule2
			continue
		}
		start := off + m.header
		mod := meData{name: text(chars(h, 28, 16)), data: span(h, start, start+field(h, 0x40, 4))}
		if bytes.HasPrefix(from(mod.data, 0x50), []byte("\x5D\x00\x00\x80\x00")) {
			return false, fmt.Errorf("%w: a module of the first type with LZMA", errPython)
		}
		m.modules = append(m.modules, mod)
		off += meModule1
	}
	end := field(m.whole, 0x18, 4) * 4
	if second {
		if err := m.tags(p, off, end); err != nil {
			return false, err
		}
	}
	if bytes.HasPrefix(from(m.data, end), []byte("$MOD")) {
		return false, fmt.Errorf("%w: a module with a file header", errPython)
	}
	// MeLLUT. The place of the data counts from the start of the container.
	at := table - m.header
	h := from(m.data, at)
	if bytes.HasPrefix(h, []byte("LLUT")) {
		m.hasTable = true
		start := field(h, 20, 4) - (at + m.header + m.container)
		m.codes = span(h, start, start+field(h, 16, 4))
		m.table = span(h, 64, 64+field(h, 4, 4)*4)
	}
	return true, nil
}

// tags is _parse_variable_mods: it reads the tagged records from off to end.
// They give no files, but the program stops at some of them.
func (m *meManifest) tags(p *parser, off, end int) error {
	const header = 8
	for off < end {
		if err := p.use(objectWork); err != nil {
			return err
		}
		h := span(m.data, off, off+header)
		if len(h) == header && allFF(h) {
			off += header
			continue
		}
		if len(h) < header || h[0] != '$' {
			return nil
		}
		off += header
		size := field(h, 4, 4)*4 - header
		tag := string(h[:4])
		body := span(from(m.data, off), 0, max(size, 0))
		switch {
		case tag == "$UDC" && len(body) < 60:
			return fmt.Errorf("%w: a cut $UDC", errPython)
		case tag == "$SKU" || tag == "$UVR":
		case size == 4 || len(body)%4 != 0:
			return fmt.Errorf("%w: a record of %d bytes", errPython, len(body))
		case tag == "$MCP" && len(body) < 8:
			return fmt.Errorf("%w: a cut $MCP", errPython)
		}
		if size == -header {
			return fmt.Errorf("%w: a record of 0 bytes", errLimit)
		}
		off += size
	}
	return nil
}

func (m *meManifest) dump(d *dumper, dir string, _ int) error {
	for i := range m.modules {
		if err := m.modules[i].dump(d, dir); err != nil {
			return err
		}
	}
	if !m.hasTable {
		return nil
	}
	name := join(dir, m.name) + ".llut"
	if err := d.write(name+".table", m.table); err != nil {
		return err
	}
	return d.write(name+".compressed", m.codes)
}

// meDirectory is CPDManifestHeader.
type meDirectory struct {
	data    []byte
	entries []meData
}

func (m *meDirectory) process(p *parser) error {
	const (
		header    = 0x10
		entrySize = 0x18
	)
	// The program passes over the first entry.
	for i := 1; i < field(m.data, 4, 4); i++ {
		if err := p.use(objectWork); err != nil {
			return err
		}
		h := from(m.data, header+i*entrySize)
		at, n := field(h, 12, 4), field(h, 16, 4)
		if at+n > len(m.data) {
			continue
		}
		e := meData{name: text(chars(h, 0, 12)), data: span(m.data, at, at+n)}
		switch at >> 24 {
		case 0:
			e.compression = meLZMA
		case 2:
			e.compression = meHuffman
		}
		if strings.Index(e.name, ".met") > 0 {
			e.compression = meStored
		}
		m.entries = append(m.entries, e)
	}
	return nil
}

func (m *meDirectory) dump(d *dumper, dir string) error {
	for _, e := range m.entries {
		// Some data has three bytes of 0 after the header of LZMA.
		if e.compression == meLZMA && bytes.Equal(span(e.data, 0x0E, 0x11), []byte{0, 0, 0}) {
			e.data = bytes.Join([][]byte{e.data[:0x0E], e.data[0x11:]}, nil)
		}
		if err := e.dump(d, dir); err != nil {
			return err
		}
	}
	return nil
}

// mePartition is PartitionEntry.
type mePartition struct {
	name       string
	hasContent bool
	data       []byte
	manifest   *meManifest
	directory  *meDirectory
}

// meContainer is MeContainer, the region of the Intel ME.
type meContainer struct {
	data       []byte
	valid      bool
	total      int
	partitions []*mePartition
}

func newMEContainer(data []byte) *meContainer {
	return &meContainer{
		data:  data,
		valid: bytes.HasPrefix(data, meHeader) || bytes.HasPrefix(from(data, 16), []byte("$FPT")),
		total: len(meHeader),
	}
}

func (c *meContainer) size() int { return c.total }

func (*meContainer) noIndex() {}

func (c *meContainer) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	const (
		header    = 0x30
		entrySize = 0x20
	)
	for i := range field(c.data, 20, 4) {
		if err := p.use(objectWork); err != nil {
			return false, err
		}
		h := from(c.data, header+i*entrySize)
		e := &mePartition{name: text(chars(h, 0, 4))}
		c.partitions = append(c.partitions, e)
		at, n := field(h, 8, 4), field(h, 12, 4)
		if at == 0xFFFFFFFF {
			c.total += entrySize
			continue
		}
		c.total += len(c.data)
		if at+n > len(c.data) {
			continue
		}
		e.hasContent = true
		e.data = span(c.data, at, at+n)
		switch {
		case bytes.HasPrefix(e.data, []byte("$CPD")):
			e.directory = &meDirectory{data: e.data}
			if err := e.directory.process(p); err != nil {
				return false, err
			}
		case bytes.HasPrefix(e.data, meManifestMagic):
			m := newMEManifest(e.data, at)
			ok, err := m.process(p)
			if err != nil {
				return false, err
			}
			if ok {
				e.manifest = m
			}
		}
	}
	return true, nil
}

func (c *meContainer) dump(d *dumper, dir string, _ int) error {
	if err := d.write(join(dir, "me-container.me"), c.data); err != nil {
		return err
	}
	dir = join(dir, "partitions")
	for _, e := range c.partitions {
		name := join(dir, e.name)
		if e.hasContent {
			if err := d.write(name+".partition", e.data); err != nil {
				return err
			}
		}
		if e.manifest != nil {
			if err := e.manifest.dump(d, name, 0); err != nil {
				return err
			}
		}
		if e.directory != nil {
			if err := e.directory.dump(d, name); err != nil {
				return err
			}
		}
	}
	return nil
}
