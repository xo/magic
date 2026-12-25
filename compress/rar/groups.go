package rar

import (
	"errors"
	"io"

	"github.com/xo/magic/compress/rar/internal/pack"
	"github.com/xo/magic/compress/rar/internal/pack50"
)

// errGroupEnd stops a packer, because the files after the last one start a new
// solid group.
var errGroupEnd = errors.New("rar: the end of a solid group")

// grouper hands the entries of a Writer to the packers, in their order. Each
// solid group has a packer of its own, so that nothing in it depends on the
// files before it. An archive that is not solid is one group.
type grouper struct {
	*Writer
	// pack packs the members of a group. It calls next after each one is
	// written. If after is not nil, the members can go on from the data of that
	// copy.
	pack func(members []int, after *File, next func(i int) error) error
	// keep writes a copy that is between two groups. It is nil if there are no
	// copies.
	keep func(i int) error
	// store writes an entry that goes past the packer. Follows tells whether
	// the group has packed data before it.
	store func(i int, follows bool) error
	// volume gives the number of the volume that is open, and of the one that
	// the last entry started in. It is nil for an archive in one piece.
	volume func() (now, began int)
}

// apart tells whether an entry goes past the packer, so that the stream of a
// solid archive goes on after it, as in rar. The packer of the older formats
// stores a member itself. It starts a new stream after it, as rars does.
func (w *Writer) apart(e *entry) bool {
	return e.Store && w.opts.Format >= RAR50
}

// between tells whether an entry is a copy that ends a solid group, because the
// packer does not know its data. In an archive that is not solid, the packer
// passes over the copies. It does so in RAR 1.3 too, where a solid archive has
// only copies or none.
func (w *Writer) between(e *entry) bool {
	return w.opts.Format > RAR13 && w.opts.Solid && !w.opts.Store && e.raw() && w.codes(e)
}

// groupEnd gives the end of the solid group that starts at an entry.
func (w *Writer) groupEnd(start int) int {
	if w.opts.Solid {
		for i := start + 1; i < len(w.entries); i++ {
			if w.entries[i].SolidStart || w.between(w.entries[i]) {
				return i
			}
		}
	}
	return len(w.entries)
}

// content gives the size of the data that one dictionary covers at most: the
// largest file, or the largest group of a solid archive.
func (w *Writer) content() int64 {
	most := int64(0)
	for start := 0; start < len(w.entries); {
		end := w.groupEnd(start)
		size := int64(0)
		for _, e := range w.entries[start:end] {
			switch {
			case w.apart(e):
			case w.opts.Solid:
				size += e.size
			default:
				size = max(size, e.size)
			}
		}
		most = max(most, size)
		start = end
	}
	return most
}

// run packs and stores every entry.
func (g *grouper) run() error {
	var after *File // The copy before the group, or nil.
	for start := 0; start < len(g.entries); {
		e := g.entries[start]
		if g.between(e) {
			if err := g.keep(start); err != nil {
				return err
			}
			after = e.copied.f
			start++
			continue
		}
		if e.SolidStart {
			after = nil
		}
		end, err := g.group(start, g.groupEnd(start), after)
		if err != nil {
			return err
		}
		start, after = end, nil
	}
	return nil
}

// group writes the entries from start on, and gives the first one that it did
// not write.
func (g *grouper) group(start, end int, after *File) (int, error) {
	var members []int
	for i := start; i < end; i++ {
		if !g.apart(g.entries[i]) {
			members = append(members, i)
		}
	}
	at, follows, home := start, after != nil, -1
	stored := func() error {
		for ; at < end && g.apart(g.entries[at]); at++ {
			if err := g.store(at, follows); err != nil {
				return err
			}
		}
		return nil
	}
	if err := stored(); err != nil || len(members) == 0 {
		return end, err
	}
	err := g.pack(members, after, func(i int) error {
		follows = follows || g.entries[i].size > 0
		at = i + 1
		resets := g.opts.Solid && g.opts.SolidByVolume && g.volume != nil
		if resets && home < 0 {
			_, home = g.volume()
		}
		if err := stored(); err != nil || !resets {
			return err
		}
		if now, _ := g.volume(); now != home && at < end {
			return errGroupEnd
		}
		return nil
	})
	if errors.Is(err, errGroupEnd) {
		return at, nil
	}
	return end, err
}

// output15 gives the members of a group to an output by the index of their
// entries.
type output15 struct {
	pack.Output
	w       *Writer
	members []int
	next    func(i int) error
}

// newPacker15 makes the packer of a group of RAR 1.3 to 4.x.
func (w *Writer) newPacker15(o pack.Options, members []int) (*pack.Packer, error) {
	list := make([]pack.Member, len(members))
	for k, i := range members {
		e := w.entries[i]
		list[k] = pack.Member{Size: e.size, Directory: e.Dir, Symlink: e.Link == LinkSymlink || e.Store}
		if e.raw() {
			list[k] = pack.Member{Directory: true} // The packer passes over it.
		}
	}
	p, err := pack.New(o, list)
	if err != nil {
		return nil, &faultError{kind: ErrOption, err: err}
	}
	return p, nil
}

// packGroup15 packs a group of RAR 1.3 to 4.x into out.
func (w *Writer) packGroup15(p *pack.Packer, members []int, out pack.Output, next func(i int) error) error {
	open := func(k int) (io.ReaderAt, error) {
		e := w.entries[members[k]]
		return io.NewSectionReader(w.input, e.off, e.size), nil
	}
	o := &output15{Output: out, w: w, members: members, next: next}
	if !w.packsAhead(members) {
		return p.Pack(open, o)
	}
	a, _ := out.(*packed15)
	judged := a != nil && a.judge != nil
	return w.packAhead(len(members), func(k int, t *tape) error {
		return p.PackMember(k, open, &tape15{tape: t, size: w.entries[members[k]].size, judged: judged})
	}, func(k int, t *tape) error {
		return t.play15(k, o)
	})
}

func (o *output15) Write(k int, b []byte) error {
	return o.Output.Write(o.members[k], b)
}

func (o *output15) Close(k int, r pack.Result) error {
	if err := o.Output.Close(o.members[k], r); err != nil {
		return err
	}
	return o.next(o.members[k])
}

// GoesOn asks the output. One that does not judge gets the rule of the packer.
func (o *output15) GoesOn(k int, packed, block, coded int64) bool {
	i := o.members[k]
	if j, ok := o.Output.(pack.Judge); ok {
		return j.GoesOn(i, packed, block, coded)
	}
	return packed+block < o.w.entries[i].size
}

// output50 is output15 for RAR 5.
type output50 struct {
	pack50.Output
	members []int
	next    func(i int) error
}

// newPacker50 makes the packer of a group of RAR 5.
func (w *Writer) newPacker50(o pack50.Options, members []int) (*pack50.Packer, error) {
	sizes := make([]int64, len(members))
	for k, i := range members {
		sizes[k] = w.entries[i].size
	}
	p, err := pack50.New(o, sizes)
	if err != nil {
		return nil, &faultError{kind: ErrOption, err: err}
	}
	return p, nil
}

// packGroup50 packs a group of RAR 5 into out.
func (w *Writer) packGroup50(p *pack50.Packer, members []int, out pack50.Output, next func(i int) error) error {
	open := func(k int) (io.Reader, error) {
		e := w.entries[members[k]]
		return io.NewSectionReader(w.input, e.off, e.size), nil
	}
	o := &output50{Output: out, members: members, next: next}
	if !w.packsAhead(members) {
		return p.Pack(open, o)
	}
	packers := newShelf(p.Clone, nil)
	return w.packAhead(len(members), func(k int, t *tape) error {
		p := packers.take()
		defer packers.put(p)
		return p.PackMember(k, open, &tape50{t})
	}, func(k int, t *tape) error {
		return t.play50(k, o)
	})
}

func (o *output50) Write(k int, b []byte) error {
	return o.Output.Write(o.members[k], b)
}

func (o *output50) Close(k int, r pack50.Result) error {
	if err := o.Output.Close(o.members[k], r); err != nil {
		return err
	}
	return o.next(o.members[k])
}
