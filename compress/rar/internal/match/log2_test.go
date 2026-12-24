package match

import (
	"math"
	"testing"
)

// The hash is of the results of log2 of glibc 2.44 on a CPU with FMA.
func TestLog2MatchesGlibc(t *testing.T) {
	t.Parallel()
	s, h := uint64(1), uint64(0)
	for i := range 5_000_000 {
		s = s*6364136223846793005 + 1442695040888963407
		a := uint32(s>>40) + 1
		b := uint32(s>>20&0xfffff) + a
		p := float64(a) / float64(b)
		if i%3 == 0 {
			p = float64(a)
		}
		h = (h ^ math.Float64bits(Log2(p))) * 1099511628211
	}
	if exp := uint64(0xd39133506897c46a); h != exp {
		t.Errorf("expected %016x, got: %016x", exp, h)
	}
}
