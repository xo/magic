//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

// Copyright (c) 2014 and 2013, the authors of uefi-firmware-parser. Under the MIT license, in LICENSE.
//
// This file translates bin/uefi-firmware-parser, uefi_firmware/__init__.py,
// base.py, utils.py and misc/checker.py of uefi-firmware-parser 1.16, at
// commit e202e576cefd1fefb3f510237bbd0aea8aedca07.

// Package uefi writes the files that uefi-firmware-parser 1.16 writes for
// UEFI firmware, with the options "-o. -q -e". binwalk-ng runs that program
// for a UEFI volume, a UEFI capsule and a flash image of Intel.
//
// The program first parses the whole input, and then writes. An exception of
// Python that it does not catch ends it with an error, and binwalk-ng then
// drops what it wrote. So the package keeps the places where Python stops: an
// error in this package stands for such an exception.
//
// The port differs from the program in these places:
//
//   - It fails on an input that keeps the program in a loop with no end, or
//     that takes too much work or memory.
//   - A name from the data can hold "..", or start with "/". The program then
//     writes outside its folder, and the package does not.
//   - The program gives bytes that it never wrote when LZMA data ends before
//     its declared size. The package takes this as bad data.
package uefi

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"unicode/utf8"
)

// errPython reports a place where the program stops with an exception.
var errPython = errors.New("uefi: the parser stops")

// errAbort reports LZMA data that is shorter than its header. An assertion of
// the program then stops it, and Python cannot catch that.
var errAbort = errors.New("uefi: the parser aborts at short LZMA data")

// errLimit reports an input that takes too much work, or keeps the program in
// a loop.
var errLimit = errors.New("uefi: the data takes too much work")

const (
	// maxDecoded is the limit of the program for one compressed section.
	maxDecoded = 100_000_000
	// maxWork limits the bytes that the parser looks at. An object counts
	// as objectWork bytes, so the limit holds the number of objects too.
	maxWork    = 4 << 30
	objectWork = 4096
	// maxPath is the length of the longest path that Linux takes.
	maxPath = 4095
	// maxFrames is the number of nested calls that Python allows, less the
	// small calls that the port does not count.
	maxFrames = 994
)

// File is one file that the program writes.
type File struct {
	Name string
	Data []byte
}

// LZMA decodes a stream of LZMA with its header of 13 bytes, or fails.
type LZMA func(src []byte, limit int) ([]byte, error)

// Extract returns the files that the program writes for data, in the order in
// which it first writes them. The bytes of a file can be a part of data. The
// list is empty when the program finds no type that it knows.
func Extract(data []byte, lzma LZMA) ([]File, error) {
	p := &parser{lzma: lzma, budget: 128<<20 + 16*len(data)}
	o, err := p.auto(data)
	if err != nil || o == nil {
		return nil, err
	}
	d := &dumper{parser: p, index: map[string]int{}, dirs: map[string]bool{"/": true}}
	if err := o.dump(d, "", 0); err != nil {
		return nil, err
	}
	return d.files, nil
}

// parser holds the state of one run.
type parser struct {
	lzma   LZMA
	budget int // the bytes that sections can still decode to
	work   int
	frames int
	// shared is the list EfiSection.subsections of the class. The program
	// adds each compressed section that it cannot decode to it, and a
	// section with no list of its own writes them all.
	shared []*autoRaw
}

// enter counts a call and n bytes of work. The caller calls leave after it.
func (p *parser) enter(n int) error {
	p.frames++
	if p.frames > maxFrames {
		return fmt.Errorf("%w: too many levels", errPython)
	}
	return p.use(n + objectWork)
}

func (p *parser) leave() { p.frames-- }

func (p *parser) use(n int) error {
	p.work += n
	if p.work > maxWork {
		return errLimit
	}
	return nil
}

// object is a FirmwareObject. size is the size that the program counts, and
// not always the length of the data.
type object interface {
	size() int
	dump(d *dumper, dir string, index int) error
}

// noIndex is an object whose dump takes no index. The program stops when it
// gives one.
type noIndex interface{ noIndex() }

// dumpIndexed is object.dump(parent, index).
func dumpIndexed(d *dumper, o object, dir string, index int) error {
	if _, ok := o.(noIndex); ok {
		return fmt.Errorf("%w: a dump with an index", errPython)
	}
	return o.dump(d, dir, index)
}

// dumper collects the files. The program can write a file again, and then
// only the last data stays.
type dumper struct {
	*parser
	files []File
	index map[string]int
	dirs  map[string]bool
}

// write is dump_data. The program goes on when it cannot write a file, as
// when its name is the name of a folder.
func (d *dumper) write(name string, data []byte) error {
	if err := d.use(objectWork); err != nil {
		return err
	}
	name = path.Join("/", name)
	if len("."+name) > maxPath {
		return nil
	}
	if d.dirs[name] {
		return nil
	}
	if i, ok := d.index[name]; ok {
		d.files[i].Data = data
		return nil
	}
	var made []string
	for dir := path.Dir(name); !d.dirs[dir]; dir = path.Dir(dir) {
		if _, ok := d.index[dir]; ok {
			return nil
		}
		made = append(made, dir)
	}
	for _, dir := range made {
		d.dirs[dir] = true
	}
	d.index[name] = len(d.files)
	d.files = append(d.files, File{Name: name[1:], Data: data})
	return nil
}

// join is os.path.join.
func join(dir, name string) string {
	if dir == "" || name != "" && name[0] == '/' {
		return name
	}
	return dir + "/" + name
}

// span is data[i:j] of Python, where a negative index counts from the end.
func span(data []byte, i, j int) []byte {
	n := len(data)
	if i < 0 {
		i = max(i+n, 0)
	}
	if j < 0 {
		j = max(j+n, 0)
	}
	i, j = min(i, n), min(j, n)
	if i >= j {
		return nil
	}
	return data[i:j]
}

// from is data[i:] of Python.
func from(data []byte, i int) []byte { return span(data, i, len(data)) }

// field reads the number of n bytes at off, where the bytes after the end of
// the data are 0, as in a structure of ctypes.
func field(data []byte, off, n int) int {
	var b [8]byte
	copy(b[:n], from(data, off))
	return int(binary.LittleEndian.Uint32(b[:]))
}

// chars reads an array of n characters of ctypes, which ends at a 0.
func chars(data []byte, off, n int) []byte {
	b := span(data, off, off+n)
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return b
}

// text is utf8_decode_safe.
func text(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return "0x[" + hex.EncodeToString(b) + "]"
}

// sguid is sguid: the text of a GUID, or "" when b is too short.
func sguid(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b),
		binary.LittleEndian.Uint16(b[4:]), binary.LittleEndian.Uint16(b[6:]), b[8:10], b[10:])
}

// searchVolumes is search_firmware_volumes: it returns the places of at most
// limit magics of a volume. A limit of 0 is no limit.
func (p *parser) searchVolumes(data []byte, limit int) ([]int, error) {
	var out []int
	for i := 32; i < len(data); i += 8 {
		if data[i] == '_' && bytes.HasPrefix(data[i:], fvMagic) {
			out = append(out, i)
			if err := p.use(objectWork); err != nil {
				return nil, err
			}
			if len(out) == limit {
				return out, p.use(i)
			}
		}
	}
	return out, p.use(len(data))
}

// raw is RawObject.
type raw struct {
	data []byte
	n    int
}

func newRaw(data []byte) *raw { return &raw{data, len(data)} }

func (r *raw) size() int { return r.n }

func (r *raw) dump(d *dumper, dir string, index int) error {
	return d.write(join(dir, fmt.Sprintf("object-%d.raw", index)), r.data)
}

// autoRaw is AutoRawObject.
type autoRaw struct {
	data []byte
	obj  object // nil when the parser knows no type
}

// newAutoRaw makes an AutoRawObject and calls its process.
func (p *parser) newAutoRaw(data []byte) (*autoRaw, error) {
	if err := p.enter(0); err != nil {
		return nil, err
	}
	defer p.leave()
	o, err := p.auto(data)
	return &autoRaw{data, o}, err
}

func (r *autoRaw) size() int { return len(r.data) }

func (r *autoRaw) dump(d *dumper, dir string, _ int) error {
	if r.obj == nil {
		return d.write(join(dir, "object.raw"), r.data)
	}
	return r.obj.dump(d, dir, 0)
}

// multi is MultiObject.
type multi []object

func (m multi) size() int {
	n := 0
	for _, o := range m {
		n += o.size()
	}
	return n
}

func (m multi) dump(d *dumper, dir string, _ int) error {
	for i, o := range m {
		if err := dumpIndexed(d, o, dir, i); err != nil {
			return err
		}
	}
	return nil
}

// processor is an object with its process, which reports whether the data is
// valid.
type processor interface {
	object
	process(p *parser) (bool, error)
}

// hasDellUpdate reports whether the header of DellUpdateBinaryTester is in b:
// 4 bytes, the 11 bytes of a magic, 1 byte and the start of zlib data, where
// the other bytes are no line feeds. The program finds the type, and has no
// parser for it.
func hasDellUpdate(b []byte) bool {
	magic := []byte("\xAA\xEE\xAA\x76\x1B\xEC\xBB\x20\xF1\xE6\x51")
	const size = 4 + 11 + 3
	for ; len(b) >= size; b = b[1:] {
		if bytes.Equal(b[4:15], magic) && bytes.IndexByte(b[:4], '\n') < 0 && b[15] != '\n' && b[16] == 0x78 && b[17] == 0x9C {
			return true
		}
	}
	return false
}

// newObject is the constructor that AutoParser finds: the last type of
// TESTERS whose header is at the start of data. It returns nil when there is
// none.
func newObject(data []byte) (processor, error) {
	h := data[:min(len(data), 200)]
	switch {
	case newVolume(h, "0").valid:
		return newVolume(data, "0"), nil
	case len(h) >= 32 && bytes.HasPrefix(h, pfhMagic):
		return &pfHeader{data: data}, nil
	case hasDellUpdate(h):
		return nil, nil
	case bytes.HasPrefix(h, pfsMagic[:7]):
		return newPFS(data)
	case newMEContainer(h).valid:
		return newMEContainer(data), nil
	case bytes.HasPrefix(h, meManifestMagic):
		return newMEManifest(data, 0), nil
	case bytes.HasPrefix(h, capsuleEFI), bytes.HasPrefix(h, capsuleUEFI):
		return newCapsule(data)
	case newFlash(h).valid:
		return newFlash(data), nil
	}
	return nil, nil
}

// auto is AutoParser and its parse. It returns nil when the parser finds no
// type, or when the data of the type is not valid.
func (p *parser) auto(data []byte) (object, error) {
	if err := p.enter(0); err != nil {
		return nil, err
	}
	defer p.leave()
	skipped := 0
	for len(data)-skipped >= 1024 && allFF(data[skipped:skipped+1024]) {
		skipped += 1024
	}
	if err := p.use(skipped); err != nil {
		return nil, err
	}
	data = data[skipped:]
	first, err := newObject(data)
	if err != nil || first == nil {
		return nil, err
	}
	if ok, err := first.process(p); err != nil || !ok {
		return nil, err
	}
	objs := []object{first}
	size := first.size()
	for size < len(data) {
		r, err := p.newAutoRaw(data[size:])
		if err != nil {
			return nil, err
		}
		if r.obj == nil {
			break
		}
		if r.obj.size() == 0 {
			return nil, fmt.Errorf("%w: an object of 0 bytes", errLimit)
		}
		size += r.obj.size()
		objs = append(objs, r.obj)
	}
	// MultiVolumeContainer.
	rest := from(data, size)
	places, err := p.searchVolumes(rest, 0)
	if err != nil {
		return nil, err
	}
	for _, i := range places {
		v := newVolume(from(rest, i-40), fmt.Sprint(i))
		ok, err := v.process(p)
		if err != nil {
			return nil, err
		}
		if ok {
			size += v.size()
			objs = append(objs, v)
		}
	}
	if size < len(data) {
		objs = append(objs, newRaw(data[size:]))
	}
	if skipped > 0 {
		// The program gives text here in place of bytes, so it makes an
		// empty file.
		objs = append([]object{&raw{n: skipped}}, objs...)
	}
	if len(objs) == 1 {
		return first, nil
	}
	return multi(objs), nil
}

// allFF reports whether every byte of b is 0xFF.
func allFF(b []byte) bool {
	for _, c := range b {
		if c != 0xFF {
			return false
		}
	}
	return true
}
