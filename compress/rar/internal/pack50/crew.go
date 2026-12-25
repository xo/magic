package pack50

import (
	"sync"

	"github.com/xo/magic/compress/rar/internal/gang"
)

// crew is a Gang with the coders and the searches that it used, which keep their
// memory for the next block or piece. A nil crew has only the goroutine of its
// caller.
type crew struct {
	*gang.Gang
	mu sync.Mutex
	// All of these are for the plan of one Packer and its clones.
	idle     []*coder
	searches []*search
}

// newCrew makes the crew of a Gang, or nil if there is no Gang.
func newCrew(g *gang.Gang) *crew {
	if g == nil {
		return nil
	}
	return &crew{Gang: g}
}

// lend gives a coder for a block of c.
func (w *crew) lend(c *coder) *coder {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(w.idle)
	if n == 0 {
		return newCoder(c.v7, c.parse)
	}
	h := w.idle[n-1]
	w.idle = w.idle[:n-1]
	h.v7, h.parse = c.v7, c.parse
	return h
}

func (w *crew) giveBack(h *coder) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Each goroutine has a block of its own, and a block can wait for the ones
	// before it.
	if len(w.idle) < 2*w.Size() {
		w.idle = append(w.idle, h)
	}
}

// each calls work with each number below n, as Gang.Each does.
func (w *crew) each(n int, work func(i int) error) error {
	if w == nil {
		return (*gang.Gang)(nil).Each(n, work)
	}
	return w.Each(n, work)
}

// lendSearch gives a search for a piece of the data of s.
func (w *crew) lendSearch(s *search) *search {
	if w == nil {
		return s
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(w.searches)
	if n == 0 {
		h := newSearch(s.c.v7, s.full)
		h.guess = s.guess
		return h
	}
	h := w.searches[n-1]
	w.searches = w.searches[:n-1]
	return h
}

func (w *crew) giveBackSearch(h *search) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.searches) < w.Size() {
		w.searches = append(w.searches, h)
	}
}

// blocks codes the blocks of a run. The format starts each block without the
// memory of the one before, so they can be coded at the same time.
type blocks struct {
	c    *coder
	emit func(packed []byte) error
	*gang.Queue
}

func (c *coder) blocks(emit func(packed []byte) error) *blocks {
	b := &blocks{c: c, emit: emit}
	if c.crew != nil {
		b.Queue = gang.NewQueue(c.crew.Gang)
	} else {
		b.Queue = gang.NewQueue(nil)
	}
	return b
}

// coder gives the coder for the next block.
func (b *blocks) coder() *coder {
	if b.c.crew == nil {
		return b.c
	}
	return b.c.crew.lend(b.c)
}

// add codes a block with h, and emits h.out after the blocks before it.
func (b *blocks) add(h *coder, code func()) error {
	return b.Add(code, func() error {
		err := b.emit(h.out)
		if h != b.c {
			b.c.crew.giveBack(h)
		}
		return err
	})
}

// mostReach is the longest history of a run that is coded next to other runs.
// Each of them has a copy of its history.
const mostReach = 4 << 20

// runs codes the runs of a member or of a solid archive. A parse that only reads
// links needs nothing from the run before but its data, so such runs can be coded
// at the same time.
type runs struct {
	c *coder
	*gang.Queue
	apart bool
}

func (k *Packer) runs() *runs {
	if k.crew == nil || k.parse.optimal || k.parse.reach > mostReach {
		return &runs{c: k.coder, Queue: gang.NewQueue(nil)}
	}
	return &runs{c: k.coder, Queue: gang.NewQueue(k.crew.Gang), apart: true}
}

// code is coder.code. It can call emit later, but on the goroutine of the caller
// and in order. Close does the calls that are left.
func (q *runs) code(r *run, emit func(packed []byte) error) (*handedTree, error) {
	if !q.apart {
		return q.c.code(r, emit)
	}
	h := q.c.crew.lend(q.c)
	h.crew = q.c.crew
	h.history = append(h.history[:0], r.combined...)
	own := *r
	own.combined = h.history
	h.coded, h.ends = h.coded[:0], h.ends[:0]
	return nil, q.Add(func() {
		_, _ = h.code(&own, func(packed []byte) error { // It gives no error, because no block does.
			h.coded = append(h.coded, packed...)
			h.ends = append(h.ends, len(h.coded))
			return nil
		})
	}, func() error {
		defer q.c.crew.giveBack(h)
		at := 0
		for _, end := range h.ends {
			if err := emit(h.coded[at:end]); err != nil {
				return err
			}
			at = end
		}
		return nil
	})
}
