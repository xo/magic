package gang

import (
	"errors"
	"math"
	"slices"
	"sync/atomic"
	"testing"
)

var errTest = errors.New("a fault")

func TestSize(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]int{-1: 1, 0: 1, 1: 1, 2: 2, 7: 7, math.MaxInt: most} {
		if got := New(n).Size(); got != want {
			t.Errorf("%d goroutines: expected %d, got: %d", n, want, got)
		}
	}
}

func TestEach(t *testing.T) {
	t.Parallel()
	for _, size := range []int{1, 2, 5} {
		g := New(size)
		var busy, most atomic.Int32
		done := make([]bool, 40)
		err := g.Each(len(done), func(i int) error {
			for n := busy.Add(1); ; {
				if m := most.Load(); n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			// A call can use the Gang too.
			err := g.Each(3, func(int) error { return nil })
			done[i] = true
			busy.Add(-1)
			return err
		})
		if err != nil {
			t.Errorf("%d goroutines: expected no error, got: %v", size, err)
		}
		if slices.Contains(done, false) {
			t.Errorf("%d goroutines: expected every call, got: %v", size, done)
		}
		if n := int(most.Load()); n > size {
			t.Errorf("%d goroutines: expected no more at the same time, got: %d", size, n)
		}
		err = g.Each(9, func(i int) error {
			if i > 3 {
				return errors.New("another fault")
			}
			if i == 3 {
				return errTest
			}
			return nil
		})
		if !errors.Is(err, errTest) {
			t.Errorf("%d goroutines: expected %v, got: %v", size, errTest, err)
		}
	}
}

func TestQueue(t *testing.T) {
	t.Parallel()
	for _, size := range []int{1, 2, 5} {
		for _, stop := range []int{100, 20, 0} {
			q := NewQueue(New(size))
			work := make([]int, 60)
			var steps []int
			for i := range work {
				err := q.Add(func() { work[i] = i * i }, func() error {
					steps = append(steps, work[i])
					if i == stop {
						return errTest
					}
					return nil
				})
				if err != nil {
					break
				}
			}
			err := q.Close()
			if want := stop < len(work); errors.Is(err, errTest) != want {
				t.Errorf("%d goroutines: expected an error: %v, got: %v", size, want, err)
			}
			if n := min(stop+1, len(work)); len(steps) != n {
				t.Errorf("%d goroutines: expected %d steps, got: %d", size, n, len(steps))
			}
			for i, v := range steps {
				if v != i*i {
					t.Errorf("%d goroutines: step %d: expected %d, got: %d", size, i, i*i, v)
				}
			}
		}
	}
}

func TestOrdered(t *testing.T) {
	t.Parallel()
	for _, size := range []int{2, 5} {
		for _, stop := range []int{100, 20, 0} {
			g := New(size)
			work := make([]int, 60)
			var steps []int
			var busy atomic.Int32
			err := g.Ordered(len(work), func(i int, stopped func() bool) {
				busy.Add(1)
				defer busy.Add(-1)
				if !stopped() {
					work[i] = i + 1
				}
				_ = g.Each(2, func(int) error { return nil })
			}, func(i int) error {
				steps = append(steps, work[i])
				if i == stop {
					return errTest
				}
				return nil
			})
			if n := busy.Load(); n != 0 {
				t.Errorf("%d goroutines: expected no work at the end, got: %d", size, n)
			}
			if want := stop < len(work); errors.Is(err, errTest) != want {
				t.Errorf("%d goroutines: expected an error: %v, got: %v", size, want, err)
			}
			if n := min(stop+1, len(work)); len(steps) != n {
				t.Errorf("%d goroutines: expected %d steps, got: %d", size, n, len(steps))
			}
			for i, v := range steps {
				if v != i+1 {
					t.Errorf("%d goroutines: step %d: expected %d, got: %d", size, i, i+1, v)
				}
			}
			// Every goroutine is free again.
			if n := len(g.free); n != size-1 {
				t.Errorf("expected %d free goroutines, got: %d", size-1, n)
			}
		}
	}
}
