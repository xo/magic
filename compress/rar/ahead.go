package rar

import (
	"errors"
	"fmt"
	"sync"

	"github.com/xo/magic/compress/rar/internal/pack"
	"github.com/xo/magic/compress/rar/internal/pack50"
)

// The files of an archive that is not solid do not depend on each other, so
// several goroutines can pack them before their turn. Each one records on a tape
// what the packer gives. The goroutine of Close plays the tapes in the order of
// the files, and does all the rest: the encryption, the headers and the volumes.
// So the archive has the same bytes as with one goroutine.

// errDropped stops a packer whose tape nobody plays any more.
var errDropped = errors.New("rar: the archive has failed")

// packsAhead tells whether files are packed before their turn.
func (w *Writer) packsAhead(members []int) bool {
	return w.gang != nil && !w.opts.Solid && !w.opts.Store && len(members) > 1
}

// packAhead calls pack with each number below n on the goroutines of w, and play
// with the tapes in order.
func (w *Writer) packAhead(n int, pack, play func(k int, t *tape) error) error {
	spools := newShelf(func() *spool { return &spool{s: w.store} }, func(p *spool) bool {
		// An idle spool keeps its temporary file, but no memory.
		return p.file != nil
	})
	tapes := make([]*tape, n)
	err := w.gang.Ordered(n, func(k int, stopped func() bool) {
		t := &tape{data: spools.take(), stopped: stopped}
		t.data.truncate(0)
		t.err = pack(k, t)
		tapes[k] = t
	}, func(k int) error {
		t := tapes[k]
		if t.err != nil {
			return t.err
		}
		err := play(k, t)
		tapes[k] = nil
		if t.data.file == nil {
			err = errors.Join(err, t.data.Close())
		}
		spools.put(t.data)
		return err
	})
	// After an error, some tapes are left.
	for _, t := range tapes {
		if t != nil {
			err = errors.Join(err, t.data.Close())
		}
	}
	for _, p := range spools.items {
		err = errors.Join(err, p.Close())
	}
	return err
}

// shelf keeps things for the next goroutine that needs one.
type shelf[T any] struct {
	mu    sync.Mutex
	items []T
	fresh func() T
	keeps func(T) bool // It tells whether to keep an item, or is nil for all.
}

func newShelf[T any](fresh func() T, keeps func(T) bool) *shelf[T] {
	return &shelf[T]{fresh: fresh, keeps: keeps}
}

func (s *shelf[T]) take() T {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.items)
	if n == 0 {
		return s.fresh()
	}
	v := s.items[n-1]
	s.items = s.items[:n-1]
	return v
}

func (s *shelf[T]) put(v T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keeps == nil || s.keeps(v) {
		s.items = append(s.items, v)
	}
}

// tape records what a packer gives for one file.
type tape struct {
	data    *spool
	stopped func() bool
	err     error // The error of the packer.
	// asked holds the questions about a large file whose answer depends on the
	// volumes. A write comes after each one.
	asked    []question
	result15 pack.Result
	result50 pack50.Result
}

// question is a call of pack.Judge.
type question struct{ packed, block, coded int64 }

func (t *tape) write(b []byte) error {
	if t.stopped() {
		return errDropped
	}
	_, err := t.data.Write(b)
	return err
}

// copyTo gives the data from off to end to write.
func (t *tape) copyTo(write func(b []byte) error, off, end int64) error {
	b := make([]byte, min(max(end-off, 0), 4*spoolChunk))
	for off < end {
		b = b[:min(end-off, int64(len(b)))]
		if n, err := t.data.ReadAt(b, off); n < len(b) {
			return err
		}
		if err := write(b); err != nil {
			return err
		}
		off += int64(len(b))
	}
	return nil
}

// tape15 is the pack.Output that records.
type tape15 struct {
	*tape
	size int64
	// judged tells that the volumes answer the questions. The answer is yes
	// here, and play15 asks again.
	judged bool
}

func (t *tape15) Write(_ int, b []byte) error { return t.write(b) }

func (t *tape15) Close(_ int, r pack.Result) error {
	t.result15 = r
	return nil
}

// GoesOn answers as output15 does for a file that no volume judges.
func (t *tape15) GoesOn(_ int, packed, block, coded int64) bool {
	if !t.judged {
		return packed+block < t.size
	}
	t.asked = append(t.asked, question{packed, block, coded})
	return true
}

// play15 gives the record to o, as the packer would.
func (t *tape) play15(k int, o *output15) error {
	if err := t.play15Data(k, o); err != nil {
		return fmt.Errorf("member %d: %w", k, err)
	}
	return nil
}

func (t *tape) play15Data(k int, o *output15) error {
	write, at := func(b []byte) error { return o.Write(k, b) }, int64(0)
	for _, q := range t.asked {
		if !o.GoesOn(k, q.packed, q.block, q.coded) {
			return o.Close(k, pack.Stored)
		}
		if err := t.copyTo(write, at, at+q.block); err != nil {
			return err
		}
		at += q.block
	}
	if err := t.copyTo(write, at, t.data.size); err != nil {
		return err
	}
	return o.Close(k, t.result15)
}

// tape50 is the pack50.Output that records.
type tape50 struct{ *tape }

func (t *tape50) Write(_ int, b []byte) error { return t.write(b) }

func (t *tape50) Close(_ int, r pack50.Result) error {
	t.result50 = r
	return nil
}

// play50 gives the record to o, as the packer would.
func (t *tape) play50(k int, o *output50) error {
	if err := t.copyTo(func(b []byte) error { return o.Write(k, b) }, 0, t.data.size); err != nil {
		return err
	}
	return o.Close(k, t.result50)
}
