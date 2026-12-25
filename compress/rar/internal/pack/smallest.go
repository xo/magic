package pack

import (
	"sync"

	"github.com/xo/magic/compress/rar/internal/gang"
)

// smallest keeps the shortest of the trials that it gets. Of two with the same
// size, it keeps the one with the lower number, so the order of the trials does
// not matter.
type smallest[T any] struct {
	mu     sync.Mutex
	found  bool
	number int
	size   int
	best   T
}

func (s *smallest[T]) offer(number, size int, v T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.found || size < s.size || size == s.size && number < s.number {
		s.found, s.number, s.size, s.best = true, number, size, v
	}
}

// try calls trial with each number below n, and gives the shortest result. trial
// gives the size of its result.
func try[T any](g *gang.Gang, n int, trial func(i int) (T, int, error)) (T, error) {
	var s smallest[T]
	err := g.Each(n, func(i int) error {
		v, size, err := trial(i)
		if err == nil {
			s.offer(i, size, v)
		}
		return err
	})
	return s.best, err
}
