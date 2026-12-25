//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2014 and 2013, the authors of uefi-firmware-parser. Under the MIT license, in LICENSE.
//
// This file translates the parts of uefi_firmware/uefi.py of
// uefi-firmware-parser 1.16 that parse and write. See uefi.go.

package uefi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"

	"github.com/xo/magic/compress/tiano"
	"github.com/xo/magic/walk/internal/flate"
)

var (
	fvMagic     = []byte("_FVH")
	capsuleEFI  = []byte("\xBD\x86\x66\x3B\x76\x0D\x30\x40\xB7\x0E\xB5\x51\x9E\x2F\xC5\xA0")
	capsuleUEFI = []byte("\xB9\x82\x91\x53\xB5\xAB\x91\x43\xB6\x9A\xE3\xA9\x43\xF7\x2F\xCC")
)

// volumeGUIDs is FIRMWARE_VOLUME_GUIDS. The value is true for a volume that
// holds files.
var volumeGUIDs = map[string]bool{
	"7a9354d9-0468-444a-81ce-0bf617d890df": true,  // FFS1
	"8c8ce578-8a3d-4f1c-9935-896185c32dd3": true,  // FFS2
	"5473c07a-3dcb-4dca-bd6f-1e9689e7349a": true,  // FFS3
	"16b45da2-7d70-4aea-a58d-760e9ecb841d": true,  // PFH1
	"e360bdba-c3ce-46be-8f37-b231e5cb9f35": true,  // PFH2
	"fff12b8d-7696-4c8b-a985-2747075b4f50": false, // NVRAM_EVSA
	guidNVAR:                               false, // NVRAM_NVAR
	"00504624-8a59-4eeb-bd0f-6b36e96128e0": false, // NVRAM_EVSA2
	"04adeead-61ff-4d31-b6ba-64f8bf901f5a": false, // APPLE_BOOT
}

const guidNVAR = "cef5b9a3-476d-497f-9fdc-e98143e0422c"

// The GUIDs of FIRMWARE_GUIDED_GUIDS.
const (
	guidLZMA   = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
	guidLZMAHP = "0ed85e23-f253-413f-a03c-901987b04397"
	guidTiano  = "a31280ad-481e-41b6-95e8-127f4c984779"
	guidVolume = "24400798-3807-4a42-b413-a1ecee205dd8"
	guidStatic = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083"
	guidGzip   = "1d301fe9-be79-4353-91c2-d23bc959ae0c"
	guidZlib   = "ce3233f5-2cd6-4d87-9152-4a238bb6d1c4"
)

// sectionTypes is EFI_SECTION_TYPES: the end of the name of the file of a
// section.
var sectionTypes = map[byte]string{
	0x01: "compressed",
	0x02: "guid",
	0x03: "disposable",
	0x10: "pe",
	0x11: "pic.pe",
	0x12: "te",
	0x13: "dxe.depex",
	0x14: "version",
	0x15: "ui",
	0x16: "ia32.16bit",
	0x17: "fv",
	0x18: "freeform.guid",
	0x19: "raw",
	0x1B: "pie.depex",
	0x1C: "smm.depex",
}

// volume is FirmwareVolume.
type volume struct {
	name     string
	valid    bool
	guid     string
	declared uint64
	data     []byte // the volume
	body     []byte // the volume after its header
	blockMap []byte
	systems  []*fileSystem
}

// volumeHeader is _HEADER_SIZE.
const volumeHeader = 0x38

// newVolume is the constructor. The volume is not valid when data does not
// start with a header of a volume whose GUID is known.
func newVolume(data []byte, name string) *volume {
	v := &volume{name: name}
	if len(data) < volumeHeader || !bytes.Equal(data[40:44], fvMagic) {
		return v
	}
	v.guid = sguid(data[16:32])
	if _, ok := volumeGUIDs[v.guid]; !ok {
		return v
	}
	v.valid = true
	v.declared = binary.LittleEndian.Uint64(data[32:])
	v.data = data[:min(v.declared, uint64(len(data)))]
	headerLen := int(binary.LittleEndian.Uint16(data[48:]))
	v.body = from(v.data, headerLen)
	v.blockMap = span(v.data, volumeHeader, headerLen)
	return v
}

// size is the size that the header declares. A size past every input is
// enough for the sums of the program.
func (v *volume) size() int { return int(min(v.declared, 1<<40)) }

// process makes a file system for each entry of the map of blocks.
func (v *volume) process(p *parser) (bool, error) {
	if !v.valid {
		return false, nil
	}
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	v.systems = nil
	var blocks []uint64
	for m := v.blockMap; len(m) > 0; m = m[8:] {
		if len(m) < 8 {
			return false, fmt.Errorf("%w: a cut block of a volume", errPython)
		}
		size, count := binary.LittleEndian.Uint32(m), binary.LittleEndian.Uint32(m[4:])
		if size == 0 && count == 0 {
			break
		}
		blocks = append(blocks, uint64(size)*uint64(count))
	}
	if len(blocks) == 0 {
		return false, nil
	}
	status := true
	data := v.body
	for _, n := range blocks {
		n = min(n, uint64(len(data)))
		if volumeGUIDs[v.guid] {
			fs := &fileSystem{data: data[:n]}
			ok, err := fs.process(p)
			if err != nil {
				return false, err
			}
			status = status && ok
			v.systems = append(v.systems, fs)
		}
		data = data[n:]
	}
	return status, nil
}

func (v *volume) dump(d *dumper, dir string, _ int) error {
	if len(v.body) == 0 {
		return nil
	}
	if err := d.write(join(dir, "volume-"+v.name+".fv"), v.data); err != nil {
		return err
	}
	for _, fs := range v.systems {
		if err := fs.dump(d, join(dir, "volume-"+v.name)); err != nil {
			return err
		}
	}
	return nil
}

// fileSystem is FirmwareFileSystem.
type fileSystem struct {
	data  []byte
	files []*file
}

// process reads the files until a header of only 0xFF.
func (fs *fileSystem) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	status := true
	for data := fs.data; len(data) >= fileHeader && !allFF(data[:fileHeader]); {
		f := newFile(data)
		if f.size < fileHeader {
			break
		}
		ok, err := f.process(p)
		if err != nil {
			return false, err
		}
		status = status && ok
		fs.files = append(fs.files, f)
		data = from(data, (f.size+7)&^7)
	}
	return status, nil
}

func (fs *fileSystem) dump(d *dumper, dir string) error {
	if err := d.write(join(dir, "filesystem.ffs"), fs.data); err != nil {
		return err
	}
	for _, f := range fs.files {
		if err := f.dump(d, dir); err != nil {
			return err
		}
	}
	return nil
}

// file is FirmwareFile.
type file struct {
	guid     string
	typ      byte
	size     int
	data     []byte // the file
	body     []byte // the file after its header
	blobs    []object
	sections []*section
}

// fileHeader is _HEADER_SIZE.
const fileHeader = 24

// newFile reads the header of a file. data has at least fileHeader bytes.
func newFile(data []byte) *file {
	f := &file{guid: sguid(data[:16]), typ: data[18], size: field(data[:23], 20, 3)}
	f.data = span(data, 0, f.size)
	f.body = span(data, fileHeader, f.size)
	return f
}

func (f *file) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	switch {
	case f.typ == 0xF0: // padding
		return true, nil
	case f.guid == guidNVAR:
		if s := newNVARStore(f.body); s != nil {
			f.blobs = append(f.blobs, s)
			return true, s.process(p)
		}
		r, err := p.newAutoRaw(f.body)
		f.blobs = append(f.blobs, r)
		return true, err
	case f.typ == 0x01: // raw
		return f.findObjects(p)
	case f.typ == 0x00:
		r, err := p.newAutoRaw(f.body)
		f.blobs = append(f.blobs, r)
		return true, err
	}
	status := true
	for data := f.body; len(data) >= 4; {
		s := newSection(data, f.guid)
		if s.noData || s.size == 0 {
			return false, nil
		}
		ok, err := s.process(p)
		if err != nil {
			return false, err
		}
		status = status && ok
		f.sections = append(f.sections, s)
		data = from(data, (s.size+3)&^3)
	}
	return status, nil
}

// findObjects is _find_objects, for a raw file.
func (f *file) findObjects(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	if v := newVolume(f.body, f.guid); v.valid {
		f.blobs = append(f.blobs, v)
		return v.process(p)
	}
	if fd := newFlash(f.body); fd.valid {
		f.blobs = append(f.blobs, fd)
		return fd.process(p)
	}
	objs, err := p.findVolumes(f.body)
	f.blobs = append(f.blobs, objs...)
	return true, err
}

// findVolumes is find_volumes: it gives the volumes in data, and what is
// between them.
func (p *parser) findVolumes(data []byte) ([]object, error) {
	if err := p.enter(0); err != nil {
		return nil, err
	}
	defer p.leave()
	var out []object
	for {
		if err := p.use(objectWork); err != nil {
			return nil, err
		}
		m := bytes.Index(data, fvMagic)
		if m < 0 {
			break
		}
		if err := p.use(m); err != nil {
			return nil, err
		}
		i := m - 40
		v := newVolume(from(data, i), "0")
		if !v.valid {
			// The program drops 48 bytes and searches again. It finds the
			// same magic, and the same volume, until the magic is gone.
			data = from(data, (m/48+1)*48)
			continue
		}
		if i > 0 {
			out = append(out, newRaw(data[:i]))
		}
		if _, err := v.process(p); err != nil {
			return nil, err
		}
		if v.size() == 0 {
			return nil, fmt.Errorf("%w: a volume of 0 bytes", errLimit)
		}
		out = append(out, v)
		data = from(data, i+v.size())
	}
	if len(data) > 0 {
		out = append(out, newRaw(data))
	}
	return out, nil
}

func (f *file) dump(d *dumper, dir string) error {
	dir = join(dir, "file-"+f.guid)
	if err := d.write(join(dir, "file.obj"), f.data); err != nil {
		return err
	}
	for i, b := range f.blobs {
		if err := dumpIndexed(d, b, dir, i); err != nil {
			return err
		}
	}
	for i, s := range f.sections {
		if err := s.dump(d, dir, i); err != nil {
			return err
		}
	}
	return nil
}

// nvarStore is NVARVariableStore.
type nvarStore struct {
	data []byte
	vars [][]byte
}

var nvarMagic = []byte("NVAR")

// newNVARStore returns nil when data does not start with a variable.
func newNVARStore(data []byte) *nvarStore {
	if !bytes.HasPrefix(data, nvarMagic) {
		return nil
	}
	return &nvarStore{data: data}
}

func (s *nvarStore) process(p *parser) error {
	total := 0
	for data := s.data; len(data) > 4 && bytes.HasPrefix(data, nvarMagic); {
		if err := p.use(objectWork); err != nil {
			return err
		}
		n := field(data, 4, 2)
		if n == 0 {
			return fmt.Errorf("%w: a variable of 0 bytes", errLimit)
		}
		total += n
		s.vars = append(s.vars, span(data, 0, n))
		data = from(data, n)
	}
	s.data = span(s.data, 0, total)
	return nil
}

func (s *nvarStore) size() int { return len(s.data) }

func (s *nvarStore) dump(d *dumper, dir string, _ int) error {
	if err := d.write(join(dir, "nvar.vars"), s.data); err != nil {
		return err
	}
	for i, v := range s.vars {
		if err := d.write(join(dir, fmt.Sprintf("variable%d.nvar", i)), v); err != nil {
			return err
		}
	}
	return nil
}

// section is FirmwareFileSystemSection.
type section struct {
	guid   string // the GUID of the object that holds the section
	typ    byte
	size   int
	large  bool
	noData bool // the header of a large section is cut, and has no data
	data   []byte
	child  child
}

// child is the parsed object of a section. The class EfiSection and its
// subclasses write themselves without an index, and so do the volumes.
type child interface {
	dump(d *dumper, dir string, index int) error
}

// newSection reads the header of a section. data has at least 4 bytes.
func newSection(data []byte, guid string) *section {
	s := &section{guid: guid, typ: data[3], size: field(data[:3], 0, 3)}
	header := 4
	if s.size == 0xFFFFFF {
		s.large = true
		header = 8
		if len(data) < header {
			s.noData = true
			return s
		}
		s.size = field(data, 4, 4)
	}
	s.data = span(data, header, s.size)
	return s
}

// unpack stops, as struct.unpack does, when b is shorter than n bytes.
func unpack(b []byte, n int) error {
	if len(b) < n {
		return fmt.Errorf("%w: %d bytes, where a structure has %d", errPython, len(b), n)
	}
	return nil
}

func (s *section) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	s.child = nil
	switch s.typ {
	case 0x01, 0x02, 0x14, 0x15, 0x17, 0x18, 0x19:
		if s.noData {
			return false, fmt.Errorf("%w: a section with no data", errPython)
		}
	}
	switch s.typ {
	case 0x01:
		if err := unpack(s.data, 5); err != nil {
			return false, err
		}
		c := &compressedSection{subsections: subsections{guid: s.guid}, typ: s.data[4], src: s.data[5:]}
		s.child = c
		return c.process(p)
	case 0x02:
		g, err := newGUIDSection(s.data, s.large)
		if err != nil {
			return false, err
		}
		ok, err := g.process(p)
		if ok {
			s.child = g
		}
		return true, err
	case 0x14:
		return true, unpack(s.data, 2)
	case 0x17:
		v := newVolume(s.data, s.guid)
		if !v.valid {
			v = newVolume(from(s.data, 4), s.guid)
		}
		if !v.valid {
			return true, nil
		}
		s.child = v
		return v.process(p)
	case 0x18:
		s.child = &subsections{}
		return true, unpack(s.data, 16)
	case 0x19:
		return true, s.processRaw(p)
	}
	return true, nil
}

// processRaw is the part of process for a raw section.
func (s *section) processRaw(p *parser) error {
	if bytes.HasPrefix(s.data, []byte("123456789A")) {
		// A header of HP is before the volume.
		v := newVolume(from(s.data, 12), s.guid)
		ok, err := v.process(p)
		if ok {
			s.child = v
		} else {
			s.child = newRaw(s.data)
		}
		return err
	}
	r, err := p.newAutoRaw(s.data)
	if err != nil || r.obj == nil {
		return err
	}
	// The program calls process of the object again, which gives the same
	// files. A MultiObject has no process.
	if _, ok := r.obj.(multi); ok {
		return fmt.Errorf("%w: a raw section with more than one object", errPython)
	}
	s.child = r.obj
	return nil
}

func (s *section) dump(d *dumper, dir string, index int) error {
	if s.noData {
		return fmt.Errorf("%w: a section with no data", errPython)
	}
	ext, ok := sectionTypes[s.typ]
	if !ok {
		ext = "unknown.bin"
	}
	name := join(dir, fmt.Sprintf("section%d", index))
	if err := d.write(name+"."+ext, s.data); err != nil || s.child == nil {
		return err
	}
	return s.child.dump(d, name, 0)
}

// subsections is EfiSection, for the sections that hold others. It also
// stands for FreeformGuidSection, which holds none.
type subsections struct {
	guid string
	// own is set when the object has a list. Without it, the list of the
	// class counts.
	own  bool
	list []child
}

// parse is process_subsections.
func (s *subsections) parse(p *parser, data []byte) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	s.own, s.list = true, nil
	status := true
	for off := 0; off < len(data); {
		off = (off + 3) &^ 3
		if off >= len(data) {
			break
		}
		if err := unpack(data[off:], 4); err != nil {
			return false, err
		}
		sub := newSection(data[off:], s.guid)
		if sub.size == 0 {
			break
		}
		ok, err := sub.process(p)
		if err != nil {
			return false, err
		}
		status = status && ok
		s.list = append(s.list, sub)
		off += sub.size
	}
	return status, nil
}

func (s *subsections) dump(d *dumper, dir string, _ int) error {
	if !s.own {
		return dumpShared(d, dir)
	}
	for i, sub := range s.list {
		if err := sub.dump(d, dir, i); err != nil {
			return err
		}
	}
	return nil
}

// dumpShared writes the list of the class. Each object with no type goes to
// the same file, so only the last one stays.
func dumpShared(d *dumper, dir string) error {
	var last *autoRaw
	for _, r := range d.shared {
		if r.obj == nil {
			last = r
		} else if err := r.dump(d, dir, 0); err != nil {
			return err
		}
	}
	if last == nil {
		return nil
	}
	return last.dump(d, dir, 0)
}

// compressedSection is CompressedSection.
type compressedSection struct {
	subsections
	typ byte
	src []byte
}

func (c *compressedSection) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	var data []byte
	var err error
	switch c.typ {
	case 0:
		return c.parse(p, c.src)
	case 1:
		data, err = p.decode(c.src, algEFI, algTiano)
	case 2:
		data, err = p.decode(c.src, algLZMA, algTiano, algEFI)
		if err == nil && data == nil && len(c.src) > 4 {
			// A header of Intel has 4 bytes more.
			data, err = p.decode(c.src[4:], algLZMA, algTiano, algEFI)
		}
	}
	if err != nil {
		return false, err
	}
	if data == nil {
		r, err := p.newAutoRaw(c.src)
		p.shared = append(p.shared, r)
		return true, err
	}
	return c.parse(p, data)
}

// guidSection is GuidDefinedSection.
type guidSection struct {
	subsections
	preamble []byte
	data     []byte
}

func newGUIDSection(data []byte, large bool) (*guidSection, error) {
	if err := unpack(data, 20); err != nil {
		return nil, err
	}
	header := 4
	if large {
		header = 8
	}
	start := field(data, 16, 2) - header
	return &guidSection{
		subsections: subsections{guid: sguid(data[:16]), own: true},
		preamble:    span(data, 20, start),
		data:        from(data, start),
	}, nil
}

// all returns the preamble and the data. They are one part of the section but
// for an offset inside its header.
func (g *guidSection) all() []byte { return bytes.Join([][]byte{g.preamble, g.data}, nil) }

func (g *guidSection) process(p *parser) (bool, error) {
	if err := p.enter(len(g.data)); err != nil {
		return false, err
	}
	defer p.leave()
	switch g.guid {
	case guidLZMA, guidLZMAHP:
		return g.decompress(p, algLZMA)
	case guidTiano:
		return g.decompress(p, algTiano)
	case guidZlib:
		const header = 0x100
		b := g.all()
		if len(b) < header || len(b)-header != field(b, 0x14, 4) {
			return false, nil
		}
		data, err := p.unzlib(b[header:])
		return g.unpacked(p, data, err)
	case guidGzip:
		data, err := p.gunzip(g.all())
		ok, err := g.unpacked(p, data, err)
		if errors.Is(err, errPython) {
			// Here the program catches every exception.
			return false, nil
		}
		return ok, err
	case guidStatic:
		ok, err := g.parse(p, g.data)
		if err != nil || len(g.list) > 0 {
			return ok, err
		}
		if ok, err := g.volume(p); ok || err != nil {
			return ok, err
		}
		r, err := p.newAutoRaw(g.data)
		g.list = append(g.list, r)
		return false, err
	case guidVolume:
		return g.volume(p)
	}
	_, err := g.volume(p)
	return true, err
}

// volume is parse_volume.
func (g *guidSection) volume(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	v := newVolume(g.data, "0")
	if !v.valid {
		return false, nil
	}
	_, err := v.process(p)
	g.list = []child{v}
	return true, err
}

// decompress is decompress_guid: the data starts at the preamble, or after
// it.
func (g *guidSection) decompress(p *parser, a algorithm) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	data, err := p.decode(g.all(), a)
	if err == nil && data == nil {
		data, err = p.decode(g.data, a)
	}
	if err != nil || data == nil {
		return false, err
	}
	g.data = data
	return g.parse(p, data)
}

// unpacked reads the sections of the data of zlib or of gzip. Their status
// does not count.
func (g *guidSection) unpacked(p *parser, data []byte, err error) (bool, error) {
	if err != nil || len(data) == 0 {
		return false, err
	}
	g.data = data
	_, err = g.parse(p, data)
	return true, err
}

func (g *guidSection) dump(d *dumper, dir string, _ int) error {
	if err := g.subsections.dump(d, dir, 0); err != nil {
		return err
	}
	if err := d.write(join(dir, "guided.preamble"), g.preamble); err != nil {
		return err
	}
	return d.write(join(dir, "guided.certs"), from(g.preamble, 172))
}

// algorithm is a decompressor of efi_compressor.
type algorithm int

const (
	algEFI algorithm = iota
	algTiano
	algLZMA
)

// decode is decompress: it returns the data of the first algorithm that
// gives any, or nil.
func (p *parser) decode(src []byte, algs ...algorithm) ([]byte, error) {
	for _, a := range algs {
		if err := p.use(len(src)); err != nil {
			return nil, err
		}
		if len(src) < 13 && a == algLZMA {
			return nil, errAbort
		}
		limit := min(maxDecoded, p.budget)
		var size uint64
		var data []byte
		var err error
		if a == algLZMA {
			size = binary.LittleEndian.Uint64(src[5:])
		} else if n, ok := tiano.Size(src); ok {
			size = uint64(n)
		}
		if size == 0 || size > maxDecoded {
			continue
		}
		switch a {
		case algLZMA:
			data, err = p.lzma(src, limit)
		case algTiano:
			data, err = tiano.Decode(src, tiano.Tiano, limit)
		default:
			data, err = tiano.Decode(src, tiano.EFI, limit)
		}
		p.budget -= len(data)
		if p.budget <= 0 || size > uint64(limit) && !errors.Is(err, tiano.ErrCorrupt) {
			return nil, errLimit
		}
		if errors.Is(err, ErrNoLZMA) {
			return nil, err
		}
		if err == nil && uint64(len(data)) == size {
			return data, nil
		}
	}
	return nil, nil
}

// ErrNoLZMA is the error of an LZMA that has no decoder. Extract then fails,
// because it cannot tell which files the program writes.
var ErrNoLZMA = errors.New("uefi: no decoder of LZMA")

// read reads a decompressor to its end, within the budget. A nil slice and no
// error stand for bad data.
func (p *parser) read(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(p.budget)))
	p.budget -= len(b)
	if p.budget <= 0 {
		return nil, errLimit
	}
	if err != nil {
		return nil, nil //nolint:nilerr // the program goes on after bad data
	}
	return b, nil
}

// inflate decodes the deflate data at the start of src, and returns the bytes
// after it.
func (p *parser) inflate(src []byte) (data, rest []byte, err error) {
	r := bytes.NewReader(src)
	data, err = p.read(flate.NewReader(r))
	return data, src[len(src)-r.Len():], err
}

// unzlib is zlib.decompress. It ignores the bytes after the stream.
func (p *parser) unzlib(src []byte) ([]byte, error) {
	if len(src) < 2 || src[0]&0xF != 8 || src[0]>>4 > 7 || src[1]&0x20 != 0 || binary.BigEndian.Uint16(src)%31 != 0 {
		return nil, nil
	}
	data, rest, err := p.inflate(src[2:])
	if err != nil || len(rest) < 4 || binary.BigEndian.Uint32(rest) != adler32.Checksum(data) {
		return nil, err
	}
	return data, nil
}

// gunzip is gzip.decompress: the members, and zeros between them and at the
// end.
func (p *parser) gunzip(src []byte) ([]byte, error) {
	var out []byte
	for len(src) > 0 {
		if err := p.use(objectWork); err != nil {
			return nil, err
		}
		body, ok := gzipHeader(src)
		if !ok {
			return nil, nil
		}
		b, tail, err := p.inflate(body)
		if err != nil || b == nil {
			return nil, err
		}
		if len(tail) < 8 || binary.LittleEndian.Uint32(tail) != crc32.ChecksumIEEE(b) || binary.LittleEndian.Uint32(tail[4:]) != uint32(len(b)) {
			return nil, nil
		}
		out = append(out, b...)
		src = bytes.TrimLeft(tail[8:], "\x00")
	}
	return out, nil
}

// gzipHeader is _read_gzip_header: it returns the bytes after the header.
func gzipHeader(b []byte) ([]byte, bool) {
	if len(b) < 10 || b[0] != 0x1F || b[1] != 0x8B || b[2] != 8 {
		return nil, false
	}
	flags := b[3]
	b = b[10:]
	if flags&4 != 0 {
		if len(b) < 2 {
			return nil, false
		}
		n := 2 + int(binary.LittleEndian.Uint16(b))
		if len(b) < n {
			return nil, false
		}
		b = b[n:]
	}
	for _, f := range []byte{8, 16} {
		if flags&f != 0 {
			i := bytes.IndexByte(b, 0)
			if i < 0 {
				i = len(b) - 1
			}
			b = b[i+1:]
		}
	}
	if flags&2 != 0 {
		if len(b) < 2 {
			return nil, false
		}
		b = b[2:]
	}
	return b, true
}

// capsule is FirmwareCapsule.
type capsule struct {
	data   []byte
	body   []byte // the data after the header
	header int
	offset int // capsule_body
	volume *volume
}

// newCapsule reads the header of a capsule. The program stops later when the
// header is cut.
func newCapsule(data []byte) (*capsule, error) {
	h := data[16:]
	c := &capsule{data: data}
	if bytes.HasPrefix(data, capsuleEFI) {
		if err := unpack(h, 64); err != nil {
			return nil, err
		}
		c.offset = field(h, 36, 4)
	} else {
		if err := unpack(h, 12); err != nil {
			return nil, err
		}
		c.offset = field(h, 0, 4)
	}
	c.header = field(h, 0, 4)
	c.body = from(data, c.header)
	return c, nil
}

func (c *capsule) size() int { return c.header + c.volume.size() }

func (c *capsule) process(p *parser) (bool, error) {
	if err := p.enter(0); err != nil {
		return false, err
	}
	defer p.leave()
	v := newVolume(from(c.body, c.offset), "0")
	if !v.valid {
		// The offset can count from the start of the header.
		v = newVolume(from(c.body, c.offset-c.header), "0")
	}
	if !v.valid {
		return false, nil
	}
	c.volume = v
	_, err := v.process(p)
	return true, err
}

func (c *capsule) dump(d *dumper, dir string, _ int) error {
	if len(c.body) == 0 {
		return nil
	}
	if err := d.write(join(dir, "capsule-Capsule.cap"), c.data); err != nil {
		return err
	}
	return c.volume.dump(d, join(dir, "capsule-Capsule"), 0)
}
