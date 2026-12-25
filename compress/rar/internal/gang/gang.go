// Package gang shares a number of goroutines between the parts of a Writer that
// can work at the same time.
//
// Nothing here changes a result. A part does its work on any goroutine, and the
// caller takes the results in the order that one goroutine would give them.
package gang

import "sync/atomic"

// Gang lends goroutines. A nil Gang lends none, and then the caller does all
// work itself.
type Gang struct {
	// free holds an item for each goroutine that can start.
	free chan struct{}
	size int
}

// most keeps the size of a Gang far from an overflow.
const most = 1 << 16

// New makes a Gang of n goroutines, with the one of the caller. It gives nil if
// that is the only one.
func New(n int) *Gang {
	if n = min(n, most); n < 2 {
		return nil
	}
	g := &Gang{free: make(chan struct{}, n), size: n}
	for range n - 1 {
		g.free <- struct{}{}
	}
	return g
}

// Size gives the number of the goroutines, with the one of the caller.
func (g *Gang) Size() int {
	if g == nil {
		return 1
	}
	return g.size
}

// try takes a goroutine if one is free.
func (g *Gang) try() bool {
	if g == nil {
		return false
	}
	select {
	case <-g.free:
		return true
	default:
		return false
	}
}

// job is work that was started, and what to do after it.
type job struct {
	done  chan struct{}
	after func() error
}

// start does work on a goroutine that the caller took.
func (g *Gang) start(work func(), after func() error) job {
	j := job{done: make(chan struct{}), after: after}
	go func() {
		defer func() {
			g.free <- struct{}{}
			close(j.done)
		}()
		work()
	}()
	return j
}

// Each calls work with each number below n, and waits for all calls. It gives
// the error of the lowest number.
func (g *Gang) Each(n int, work func(i int) error) error {
	if g == nil || n < 2 {
		for i := range n {
			if err := work(i); err != nil {
				return err
			}
		}
		return nil
	}
	errs := make([]error, n)
	q := NewQueue(g)
	for i := range n {
		// The queue has no error, because nothing after the work fails.
		_ = q.Add(func() { errs[i] = work(i) }, func() error { return nil })
	}
	_ = q.Close()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// Queue does pieces of work at the same time, and the steps after them one by
// one, in order, on the goroutine of the caller.
type Queue struct {
	g       *Gang
	pending []job
	err     error
}

// NewQueue makes a Queue. The caller must call Close.
func NewQueue(g *Gang) *Queue {
	return &Queue{g: g}
}

// Add does work, on another goroutine if one is free. After is the step after
// it. The error is the one of a step. After an error, nothing is done any more.
func (q *Queue) Add(work func(), after func() error) error {
	if q.err != nil {
		return q.err
	}
	switch {
	case q.g.try():
		q.pending = append(q.pending, q.g.start(work, after))
	case len(q.pending) == 0:
		work()
		q.err = after()
		return q.err
	default:
		work()
		done := make(chan struct{})
		close(done)
		q.pending = append(q.pending, job{done: done, after: after})
	}
	for len(q.pending) != 0 && q.err == nil {
		if len(q.pending) < q.g.size {
			select {
			case <-q.pending[0].done:
			default:
				return nil
			}
		}
		q.step()
	}
	return q.err
}

// step waits for the oldest work, and does the step after it.
func (q *Queue) step() {
	j := q.pending[0]
	<-j.done
	q.pending = append(q.pending[:0], q.pending[1:]...)
	if q.err == nil {
		q.err = j.after()
	}
}

// Close waits for all work, and does the steps that are left.
func (q *Queue) Close() error {
	for len(q.pending) != 0 {
		q.step()
	}
	return q.err
}

// ahead is how many pieces of work Ordered has for each goroutine, so that a
// long one does not stop the others.
const ahead = 4

// Ordered calls work with each number below n on the goroutines of the Gang,
// and after with each number in order on the goroutine of the caller. After an
// error of after, it starts no more work. Work that is still busy can ask
// stopped whether its result is wanted. Ordered always waits for all work.
//
// The caller only waits here, so its share of the Gang goes to the work. The
// Gang must not be nil.
func (g *Gang) Ordered(n int, work func(i int, stopped func() bool), after func(i int) error) error {
	g.free <- struct{}{}
	defer func() { <-g.free }()
	var (
		stop    atomic.Bool
		pending []job
		next    int
		err     error
	)
	for next < n && err == nil || len(pending) != 0 {
		var free, done chan struct{}
		if next < n && err == nil && len(pending) < ahead*g.size {
			free = g.free
		}
		if len(pending) != 0 {
			done = pending[0].done
		}
		select {
		case <-done:
			j := pending[0]
			pending = append(pending[:0], pending[1:]...)
			if err == nil {
				if err = j.after(); err != nil {
					stop.Store(true)
				}
			}
		case <-free:
			i := next
			next++
			pending = append(pending, g.start(func() { work(i, stop.Load) }, func() error { return after(i) }))
		}
	}
	return err
}
