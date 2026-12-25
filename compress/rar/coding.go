package rar

import (
	"github.com/xo/magic/compress/rar/internal/pack"
	"github.com/xo/magic/compress/rar/internal/pack50"
)

// Coding is the way that a Writer packs files of RAR 2.9 to 4.x. RAR 5 has only
// one.
type Coding uint8

// The codings.
const (
	CodingAuto Coding = iota // PPMd is tried on text, from level 3 on.
	CodingLZ                 // Matches with the data before.
	CodingPPMd               // A model that predicts each byte. It suits text.
)

// FilterKind is a way to change the data of a file so that it packs better. A
// reader undoes it.
type FilterKind uint8

// The kinds of filter.
const (
	// FilterAuto looks for the filters that make a file smaller. Level 1 of
	// RAR 5 uses none.
	FilterAuto FilterKind = iota
	// FilterNone uses no filter.
	FilterNone
	// FilterDelta stores the differences between bytes that are Filter.Channels
	// apart. It suits tables and sound.
	FilterDelta
	// FilterE8 turns the targets of the calls of an x86 program into addresses.
	FilterE8
	// FilterE8E9 is FilterE8 for calls and jumps.
	FilterE8E9
	// FilterARM turns the targets of the calls of an ARM program into
	// addresses. It needs RAR 5.
	FilterARM
	// FilterItanium does the same for a program of the Intel Itanium. This and
	// the kinds below need RAR 2.9 to 4.x.
	FilterItanium
	// FilterRGB predicts the pixels of a picture of 24 bits. Filter.Width is
	// the size of its rows.
	FilterRGB
	// FilterAudio predicts the samples of Filter.Channels channels of 8 bits.
	FilterAudio
)

// Filter tells a Writer which filter to use. The zero value lets it choose.
type Filter struct {
	Kind FilterKind
	// Channels is for FilterDelta and FilterAudio.
	Channels int
	// Width is the bytes in a row of a picture, for FilterRGB. It is a multiple
	// of 3.
	Width int
}

// named tells whether the filter goes on every file.
func (f Filter) named() bool {
	return f.Kind > FilterNone
}

// checkCoding refuses a choice of the coding and the filters that the format
// does not have.
func (o *WriterOptions) checkCoding() error {
	f := o.Filter
	kinds29 := f.Kind != FilterARM
	kinds50 := f.Kind <= FilterARM
	switch {
	case o.Coding > CodingPPMd:
		return fault(ErrOption, "an unknown coding")
	case f.Kind > FilterAudio:
		return fault(ErrOption, "an unknown filter")
	case o.Coding != CodingAuto && o.Format != RAR29:
		return fault(ErrOption, "the format has no choice of the coding")
	case f.named() && (o.Format < RAR29 || o.Format == RAR29 && !kinds29 || o.Format >= RAR50 && !kinds50):
		return fault(ErrOption, "the format does not have the filter")
	case o.Store && (f.named() || o.Coding != CodingAuto):
		return fault(ErrOption, "a stored archive has no filter and no coding")
	case o.Solid && f.named() && o.Format >= RAR50:
		return fault(ErrOption, "a solid archive of RAR 5 chooses its own filters")
	}
	if f.Kind == FilterDelta && o.Format >= RAR50 && (f.Channels < 1 || f.Channels > pack50.MaxChannels) {
		return fault(ErrOption, "a delta filter of RAR 5 has 1 to 32 channels")
	}
	return nil
}

// filter15 gives the filter to the packer of RAR 1.3 to 4.x.
func (o *WriterOptions) filter15(p *pack.Options) {
	switch o.Coding {
	case CodingLZ:
		p.Method = pack.MethodLZ
	case CodingPPMd:
		p.Method = pack.MethodPPMd
	}
	if o.Format < RAR29 {
		return // These formats have no filters to turn off.
	}
	f := pack.Filter{Channels: o.Filter.Channels, Width: o.Filter.Width}
	switch o.Filter.Kind {
	case FilterAuto:
		return
	case FilterNone:
		p.Search = pack.SearchNone
		return
	case FilterDelta:
		f.Kind = pack.FilterDelta
	case FilterE8:
		f.Kind = pack.FilterE8
	case FilterE8E9:
		f.Kind = pack.FilterE8E9
	case FilterItanium:
		f.Kind = pack.FilterItanium
	case FilterRGB:
		f.Kind = pack.FilterRGB
	case FilterAudio:
		f.Kind = pack.FilterAudio
	}
	p.Search, p.Filter = pack.SearchNamed, f
}

// filter50 gives the filter to the packer of RAR 5.
func (o *WriterOptions) filter50(p *pack50.Options) {
	f := pack50.Filter{Channels: o.Filter.Channels}
	switch o.Filter.Kind {
	case FilterAuto:
		return
	case FilterNone:
		p.Search = pack50.None
		return
	case FilterDelta:
		f.Kind = pack50.Delta
	case FilterE8:
		f.Kind = pack50.E8
	case FilterE8E9:
		f.Kind = pack50.E8E9
	case FilterARM:
		f.Kind = pack50.ARM
	}
	p.Search, p.Filter = pack50.Named, f
}
