// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the planning of src/rar13/write.rs,
// src/rar15_40/write.rs, src/legacy_write.rs and src/incompressible.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74), and
// changes it: it gives packed bytes to an Output, and writes no archive.

// Package pack codes the members of the RAR formats before 5: 1.3, 1.4, 1.5,
// 2.0, and 2.9 to 4.x. It decides how each member is coded, and whether the
// archive stores it. The archive writer adds the headers, the checksums and the
// encryption.
package pack

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/bits"

	"github.com/xo/magic/compress/rar/internal/gang"
)

// The errors of this package.
var (
	// ErrOption reports options that the format does not have.
	ErrOption = errors.New("the format does not have the option")
	// ErrSourceChanged reports a member that does not have the size that the
	// writer was told.
	ErrSourceChanged = errors.New("the size of the source changed")
)

// Format is the format of an archive.
type Format uint8

// The formats. RAR14 stands for 1.3 too.
const (
	RAR14 Format = iota
	RAR15
	RAR20
	RAR29
	RAR30
	RAR40
)

// Method chooses between the two algorithms of RAR 2.9 to 4.x.
type Method uint8

// The methods.
const (
	// MethodAuto tries PPMd on text from level 3 on, and else uses LZ. With a
	// named filter it is MethodLZ, which the builder of rars chooses then.
	MethodAuto Method = iota
	MethodLZ
	MethodPPMd
)

// Search tells which filters RAR 2.9 to 4.x uses.
type Search uint8

// The searches.
const (
	// SearchAuto looks for the filters that make a member smaller.
	SearchAuto Search = iota
	SearchNone
	// SearchNamed uses Options.Filter on every member.
	SearchNamed
)

// DefaultLevel is the level of rars when none is given. It is not the same as
// any other level of RAR 2.9 to 4.x. In RAR 1.3 to 1.5 it codes as level 5,
// and in RAR 2.0 as level 3.
const DefaultLevel = -1

// Options are the settings of an archive.
type Options struct {
	Format Format
	// Level is from 0, which stores, to 5, or DefaultLevel.
	Level int
	// Solid makes the members one stream.
	Solid bool
	// Volumes tells that the archive is a set of volumes. RAR 1.3 packs the
	// member of a set on its own.
	Volumes bool
	// Dict is the size of the dictionary, a power of two from 64 KiB to 4 MiB.
	// 0 fits it to the members. RAR 1.3 to 1.5 always use 64 KiB.
	Dict int64
	// Method, Search and Filter are for RAR 2.9 to 4.x.
	Method Method
	Search Search
	Filter Filter
	// Gang has the goroutines that the Packer can use, or is nil. The packed
	// bytes are the same with any number of them.
	Gang *gang.Gang
}

// Member is what the packer must know of a member before it reads it.
type Member struct {
	Size int64
	// Directory is for a member without data, and Symlink for one that the
	// archive must store.
	Directory, Symlink bool
}

// Result is what a member packed to.
type Result struct {
	// Packed is the number of the bytes that Output.Write got.
	Packed int64
	// Store tells that the archive must hold the member as it is, and not the
	// bytes that Output.Write got.
	Store bool
	// Method is the method byte of the header.
	Method uint8
	// Solid is the solid flag of the header of the member.
	Solid bool
}

// Output takes the members in their order.
type Output interface {
	// Write takes the next packed bytes of a member. It must not keep them.
	Write(member int, packed []byte) error
	// Close takes the end of a member. A member that the archive stores can
	// come without any Write.
	Close(member int, r Result) error
}

// Judge is an Output that decides whether a member of more than 64 MiB, or one
// of RAR 2.9 to 4.x of more than 16 MiB, goes on. Without it, a member goes on
// as long as it is smaller than its data. In a set of volumes, rars also goes
// on with a member that fills its first volume and has grown by no more than
// 1/CommitGrowth by then, since the part before is out of reach.
type Judge interface {
	// GoesOn is called before each Write. packed is the size of the bytes
	// before, block that of the next ones, and coded how much of the member
	// they are together.
	GoesOn(member int, packed, block, coded int64) bool
}

// Stored is the result of a member of RAR 1.5 to 4.x that the archive stores.
var Stored = Result{Store: true, Method: methodStore}

// CommitGrowth gives the growth that a member can have in its first volume.
func (f Format) CommitGrowth() int64 {
	if f <= RAR15 {
		return 48
	}
	return 128
}

func (f Format) is29() bool { return f >= RAR29 }

// packedFunc takes packed bytes, and how many bytes of the member are coded.
// It returns false to stop the coding.
type packedFunc func(packed []byte, coded int64) (bool, error)

// sourceError turns the end of a source into ErrSourceChanged.
func sourceError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrSourceChanged
	}
	return fmt.Errorf("reading source: %w", err)
}

// grow returns b with n more bytes, whose values are not set.
func grow(b []byte, n int) []byte {
	if len(b)+n <= cap(b) {
		return b[:len(b)+n]
	}
	return append(b, make([]byte, n)...)
}

const (
	maxDict = 4 << 20
	// streamAbove is the size above which a member is coded as it is read, and
	// streamBinaryAbove that of a member that is not text.
	streamAbove       = 64 << 20
	streamBinaryAbove = 16 << 20
	// chainTrial is how much of a solid archive tells its PPMd model.
	chainTrial = 1 << 20
	// literalTrial is the size up to which PPMd is also tried without matches.
	literalTrial = 256 << 10
	// minStore is the size from which a member is stored where any smaller one
	// is not worth it.
	minStore = 1024

	methodStore13 = 0
	methodBest13  = 5
	methodStore   = 0x30
	methodDefault = 0x33
)

// fitDictionary gives the smallest dictionary of the format that reaches
// across content bytes.
func fitDictionary(f Format, content int64) int64 {
	size, most := int64(64<<10), int64(maxDict)
	switch f {
	case RAR14, RAR15:
		most = size
	case RAR29, RAR30, RAR40:
		size = 128 << 10
	}
	for size < most && size <= content {
		size *= 2
	}
	return size
}

// Packer packs the members of one archive.
type Packer struct {
	opts    Options
	members []Member
	// models are the PPMd models that the level tries.
	models []model29
	// state is what the first member goes on from, or nil.
	state *State
}

// New makes a Packer for the members of an archive.
func New(o Options, members []Member) (*Packer, error) {
	content := int64(0)
	for i, m := range members {
		switch {
		case m.Size < 0 || m.Directory && m.Size != 0:
			return nil, fmt.Errorf("member %d: %w", i, ErrSourceChanged)
		case !o.Solid:
			content = max(content, m.Size)
		case content+m.Size < content:
			content = 1<<63 - 1
		default:
			content += m.Size
		}
	}
	if err := o.check(); err != nil {
		return nil, err
	}
	if o.Search == SearchNamed && o.Method == MethodAuto {
		o.Method = MethodLZ
	}
	if o.Dict == 0 {
		o.Dict = fitDictionary(o.Format, content)
	}
	return &Packer{opts: o, members: members, models: modelsForLevel29(o.Level)}, nil
}

func (o *Options) check() error {
	switch {
	case o.Format > RAR40:
		return fmt.Errorf("%w: an unknown format", ErrOption)
	case o.Level < DefaultLevel || o.Level > 5:
		return fmt.Errorf("%w: the level must be from 0 to 5", ErrOption)
	case o.Dict != 0 && (o.Dict < 64<<10 || o.Dict > maxDict || o.Dict&(o.Dict-1) != 0):
		return fmt.Errorf("%w: the dictionary must be a power of two from 64 KiB to 4 MiB", ErrOption)
	case o.Dict > 64<<10 && o.Format == RAR14:
		return fmt.Errorf("%w: the dictionary is always 64 KiB", ErrOption)
	case o.Method > MethodPPMd || o.Search > SearchNamed:
		return fmt.Errorf("%w: an unknown method or search", ErrOption)
	case !o.Format.is29() && (o.Method != MethodAuto || o.Search != SearchAuto):
		return fmt.Errorf("%w: no choice of methods or filters", ErrOption)
	case o.Search == SearchNamed:
		return o.Filter.check()
	}
	return nil
}

// check refuses a filter that no archive can name.
func (f Filter) check() error {
	switch f.Kind {
	case FilterDelta, FilterAudio:
		if f.Channels < 1 || f.Channels > maxDeltaChannels {
			return fmt.Errorf("%w: the channel count is out of range", ErrFilter)
		}
	case FilterRGB:
		if f.Width <= 0 || f.Width%3 != 0 || f.PosR < 0 || f.PosR > 2 {
			return fmt.Errorf("%w: the width is not a row of pixels", ErrFilter)
		}
	}
	_, _, err := f.chunking()
	return err
}

// Dict gives the size of the dictionary.
func (p *Packer) Dict() int64 {
	return p.opts.Dict
}

// DictFlags gives the bits of the size of the dictionary in the flags of a
// file header of RAR 1.5 to 4.x. A directory has 0xe0 there from RAR 2.0 on.
func (p *Packer) DictFlags() uint16 {
	return uint16(bits.TrailingZeros64(uint64(p.opts.Dict))-16) << 5
}

// Pack packs the members into out. open gives the data of a member. It can be
// called more than once for one member, and it is not called for a member that must be
// stored. A source that is an io.Closer is closed.
func (p *Packer) Pack(open func(member int) (io.ReaderAt, error), out Output) error {
	var c *chain
	if p.opts.Solid && p.opts.Level != 0 && !(p.opts.Format == RAR14 && p.opts.Volumes) {
		var err error
		if c, err = p.startChain(open); err != nil {
			return err
		}
	}
	for i := range p.members {
		if err := p.packMember(i, c, open, out); err != nil {
			return fmt.Errorf("member %d: %w", i, err)
		}
	}
	return nil
}

// PackMember packs one member of an archive that is not solid, as Pack does.
// Several goroutines can call it at the same time.
func (p *Packer) PackMember(i int, open func(member int) (io.ReaderAt, error), out Output) error {
	if err := p.packMember(i, nil, open, out); err != nil {
		return fmt.Errorf("member %d: %w", i, err)
	}
	return nil
}

func (p *Packer) packMember(i int, c *chain, open func(int) (io.ReaderAt, error), out Output) error {
	m := &p.members[i]
	r := Result{Store: true, Method: methodStore}
	running := c != nil && c.running
	streamed := false
	if m.Directory || m.Symlink || p.opts.Level == 0 {
		if m.Symlink && c != nil {
			p.reset(c)
		}
	} else {
		src, err := open(i)
		if err != nil {
			return err
		}
		write := func(packed []byte) error { return out.Write(i, packed) }
		var goesOn func(packed, block, coded int64) bool
		if j, ok := out.(Judge); ok {
			goesOn = func(packed, block, coded int64) bool { return j.GoesOn(i, packed, block, coded) }
		}
		r, streamed, err = p.code(m.Size, src, c, write, goesOn)
		if closer, ok := src.(io.Closer); ok {
			err = errors.Join(err, closer.Close())
		}
		if err != nil {
			return err
		}
	}
	if c != nil {
		r.Solid = (!r.Store || m.Directory) && running
		switch {
		case m.Directory:
		case r.Store:
			c.running = false
		default:
			c.running = running || streamed || m.Size != 0 || r.Packed != 0
		}
	}
	if p.opts.Format == RAR14 {
		// RAR 1.3 marks every member of a solid archive.
		r.Solid = p.opts.Solid
		r.Method = methodBest13
		if r.Store {
			r.Method = methodStore13
		}
	}
	return out.Close(i, r)
}

// chain is the encoder that the members of a solid archive share.
type chain struct {
	rar13 *encoder13
	rar20 *encoder20
	rar29 *encoder29
	// running tells that a member before the next one was coded.
	running bool
}

// reset ends the run of a chain after a member that is stored.
func (p *Packer) reset(c *chain) {
	*c = *p.newChain(p.models)
}

func (p *Packer) newChain(models []model29) *chain {
	switch o := &p.opts; o.Format {
	case RAR14, RAR15:
		return &chain{rar13: newEncoder13(optionsForLevel13(o.Level))}
	case RAR20:
		return &chain{rar20: &encoder20{opts: optionsForLevel20(o.Level, o.Solid, int(o.Dict))}}
	}
	e := newEncoder29(p.options29(), models)
	e.gang = p.opts.Gang
	return &chain{rar29: e}
}

// startChain makes the encoder of a solid archive. If the first members are
// small, they choose the PPMd model.
func (p *Packer) startChain(open func(int) (io.ReaderAt, error)) (*chain, error) {
	c := p.firstChain(p.models)
	if c.rar29 == nil || len(p.models) < 2 || p.opts.Method == MethodLZ || c.rar29.ppmd != nil {
		return c, nil
	}
	n, size := 0, int64(0)
	for _, m := range p.members {
		if size >= chainTrial || m.Size >= chainTrial {
			break
		}
		size += m.Size
		n++
	}
	if n < 2 {
		return c, nil
	}
	best, smallest := 0, int64(0)
	for i := range p.models {
		trial := p.firstChain(p.models[i : i+1])
		var out counter
		for m := range n {
			if err := p.packMember(m, trial, open, &out); err != nil {
				return nil, fmt.Errorf("member %d: %w", m, err)
			}
			if out.last.Store {
				out.total += p.members[m].Size
			} else {
				out.total += out.last.Packed
			}
			// A store in the trial starts a chain with every model, as in
			// rars.
		}
		if i == 0 || out.total < smallest {
			best, smallest = i, out.total
		}
		if i == 0 && trial.rar29.ppmd == nil {
			return c, nil
		}
	}
	return p.firstChain(p.models[best : best+1]), nil
}

// counter is an Output that only counts.
type counter struct {
	total int64
	last  Result
}

func (c *counter) Write(int, []byte) error { return nil }

func (c *counter) Close(_ int, r Result) error {
	c.last = r
	return nil
}

// method gives the method byte of a member that is packed.
func (p *Packer) method() uint8 {
	if p.opts.Level < 0 {
		return methodDefault
	}
	return methodStore + uint8(p.opts.Level)
}

func (p *Packer) options29() options29 {
	return optionsForLevel29(p.opts.Level, int(p.opts.Dict))
}

// code codes a member of a level above 0. c is nil unless the archive is
// solid. It also tells whether the member was coded as it was read.
func (p *Packer) code(size int64, src io.ReaderAt, c *chain, write func([]byte) error, goesOn func(packed, block, coded int64) bool) (Result, bool, error) {
	o := &p.opts
	stored := Result{Store: true, Method: methodStore}
	streams := size > streamAbove
	if !streams && o.Format.is29() && o.Method == MethodAuto && o.Search != SearchNamed && size > streamBinaryAbove {
		text, err := sampleText(src, size)
		if err != nil {
			return stored, false, err
		}
		streams = !text.readsAsText()
	}
	if c == nil {
		store, err := p.samplesSayStore(src, size)
		if err != nil || store {
			return stored, streams, err
		}
	}
	if o.Format.is29() && !streams {
		packed, err := p.codeWhole(src, size, c)
		if err != nil || packed == nil {
			return stored, false, err
		}
		if err := write(packed); err != nil {
			return stored, false, err
		}
		return Result{Packed: int64(len(packed)), Method: p.method()}, false, nil
	}

	// A member that grows is stored, but not in a solid archive of RAR 1.3 or
	// 1.5, and a small one only where that is always better.
	storable := c == nil || o.Format > RAR15
	if c != nil && size < minStore || o.Format == RAR15 && size < minStore {
		storable = false
	}
	if !streams || goesOn == nil {
		goesOn = func(packed, block, _ int64) bool { return packed+block < size }
	}
	packed := int64(0)
	out := func(b []byte, coded int64) (bool, error) {
		if storable && !goesOn(packed, int64(len(b)), coded) {
			return false, nil
		}
		packed += int64(len(b))
		return true, write(b)
	}
	r := io.NewSectionReader(src, 0, size)
	var done bool
	var err error
	switch {
	case o.Format.is29():
		done, err = p.stream29(src, size, c, leading(c, out))
	case o.Format == RAR20:
		e := c
		if e == nil {
			e = p.newChain(nil)
		}
		done, err = e.rar20.encode(r, size, out)
	default:
		e := c
		if e == nil {
			e = p.newChain(nil)
		}
		done, err = e.rar13.encode(r, size, chunk13, out)
	}
	if err != nil {
		return stored, streams, err
	}
	if !done || storable && !streams && packed >= size {
		if c != nil {
			p.reset(c)
		}
		return stored, streams, nil
	}
	return Result{Packed: packed, Method: p.method()}, streams, nil
}

const (
	sampleCount = 16
	sampleSize  = 64 << 10
	// leastSampled is the size of the smallest member that is sampled.
	leastSampled = 1 << 20
	// probes20 is how many samples RAR 2.0 takes with the options of the
	// level.
	probes20 = 4
)

// samplesSayStore tells whether samples of a member do not get 1/200 smaller.
func (p *Packer) samplesSayStore(src io.ReaderAt, size int64) (bool, error) {
	o := &p.opts
	if size < leastSampled || o.Search == SearchNamed || o.Format == RAR14 && o.Volumes {
		return false, nil
	}
	n := min(sampleSize, size/(2*sampleCount))
	segment := size / sampleCount
	sample := make([]byte, n)
	saved := int64(0)
	for i := range int64(sampleCount) {
		if err := readAt(src, sample, i*segment+(segment-n)/2); err != nil {
			return false, err
		}
		packed, err := p.probe(sample)
		if err != nil {
			return false, err
		}
		saved += max(n-int64(packed), 0)
		if saved*1000 >= n*sampleCount*5 {
			return false, nil
		}
	}
	if o.Format != RAR20 {
		return true, nil
	}
	n = max(int64(p.newChain(nil).rar20.opts.maxDistance), 64<<10)
	if size < n*4*probes20 {
		return true, nil
	}
	sample = make([]byte, n)
	stride := size / probes20
	for i := range int64(probes20) {
		if err := readAt(src, sample, i*stride+(stride-n)/2); err != nil {
			return false, err
		}
		packed, err := packedSize20(sample, p.newChain(nil).rar20.opts)
		if err != nil || int64(packed) < n {
			return false, err
		}
	}
	return true, nil
}

// probe gives the packed size of a sample at level 1.
func (p *Packer) probe(sample []byte) (int, error) {
	switch p.opts.Format {
	case RAR14, RAR15:
		var b []byte
		_, err := newEncoder13(optionsForLevel13(1)).encode(bytes.NewReader(sample), int64(len(sample)), chunk13, collect(&b))
		return len(b), err
	case RAR20:
		return packedSize20(sample, optionsForLevel20(1, false, len(sample)))
	}
	o := optionsForLevel29(1, len(sample))
	o.skipAfter = 0
	return packedSize29(sample, o)
}

func packedSize20(b []byte, o options20) (int, error) {
	var out []byte
	_, err := (&encoder20{opts: o}).encode(bytes.NewReader(b), int64(len(b)), collect(&out))
	return len(out), err
}

func packedSize29(b []byte, o options29) (int, error) {
	packed, err := lz29(b, o, nil)
	return len(packed), err
}

// readAt fills b from off on.
func readAt(src io.ReaderAt, b []byte, off int64) error {
	n, err := src.ReadAt(b, off)
	if n == len(b) {
		return nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return sourceError(err)
}

// sampleText judges a member by its start, its middle and its end.
func sampleText(src io.ReaderAt, size int64) (textScore, error) {
	var t textScore
	b := make([]byte, min(size, textSample))
	for _, start := range textOffsets(size) {
		if err := readAt(src, b, start); err != nil {
			return t, err
		}
		t.add(b)
	}
	return t, nil
}
