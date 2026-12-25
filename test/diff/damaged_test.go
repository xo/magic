package diff

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xo/magic/internal/engine"
	"github.com/xo/magic/internal/table"
	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// TestDamagedMatchesTheOracle holds the names of the faults of damaged
// compressed data, and the data that comes before a cut. Each compressed file
// gives copies that are cut short, that hold other data after the end, and
// that have a few bits changed. The answers for gzip, zlib and xz data must be
// the same. The decoders of the other formats do not find each fault that the
// libraries of C find, so the test bounds how many of those answers differ.
// Most of them are zstd data for which libzstd finds a wrong checksum, and the
// decoder of Go a wrong block before it.
func TestDamagedMatchesTheOracle(t *testing.T) {
	const (
		copies = 300
		flags  = engine.Compress
	)
	o := oracle.Open(t)
	db, err := table.Load()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	e := engine.New(db)
	inputs, err := corpus.All()
	if err != nil {
		t.Fatal(err)
	}
	// The files of compress/xz have a filter for machine code or for delta
	// before LZMA2.
	filters, err := filepath.Glob("../../compress/xz/testdata/*.xz")
	if err != nil || len(filters) == 0 {
		t.Fatalf("expected the files of compress/xz, got: %d, %v", len(filters), err)
	}
	for _, p := range filters {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, corpus.Input{Name: filepath.Base(p), Data: b})
	}
	type sample struct {
		name string
		most int // the most answers that can differ
	}
	tests := make([]sample, 0, 6+len(filters))
	tests = append(tests, []sample{
		{"testdata/utf8.txt.gz", 0},
		{"testdata/utf8.txt.zlib", 0},
		{"test/corpus/testdata/utf8.txt.bz2", 5},
		{"test/corpus/testdata/utf8.txt.xz", 0},
		{"test/corpus/testdata/utf8.txt.lzma", 5},
		{"test/corpus/testdata/utf8.txt.zst", 45},
	}...)
	for _, p := range filters {
		tests = append(tests, sample{filepath.Base(p), 0})
	}
	for _, test := range tests {
		name := test.name
		i := slices.IndexFunc(inputs, func(in corpus.Input) bool { return in.Name == name })
		if i < 0 {
			t.Errorf("expected %s in the corpus", name)
			continue
		}
		src := inputs[i].Data
		rng := rand.New(rand.NewPCG(0x64616d61676564, uint64(len(src))))
		var diffs []string
		errs := map[string]bool{}
		for k := range copies {
			b, what := damage(rng, src, k)
			want, err := o.Buffer(b, int(flags))
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range errorAny.FindAllString(want.Text, -1) {
				errs[s] = true
			}
			got, gerr := e.Buffer(b, flags)
			if d := compare(want, got, gerr); d != "" {
				diffs = append(diffs, fmt.Sprintf("%s, copy %d, %s: %s", name, k, what, d))
			}
		}
		t.Logf("%s: %d of %d answers differ, %d faults", name, len(diffs), copies, len(errs))
		if len(diffs) <= test.most {
			continue
		}
		t.Errorf("%s: %d of %d answers differ from the oracle, and at most %d can", name, len(diffs), copies, test.most)
		for _, d := range diffs[:min(len(diffs), 10)] {
			t.Error(d)
		}
	}
}

// damage returns the copy k of src, and what is wrong with it.
func damage(rng *rand.Rand, src []byte, k int) ([]byte, string) {
	switch k % 4 {
	case 0:
		n := rng.IntN(len(src))
		return bytes.Clone(src[:n]), fmt.Sprintf("cut to %d bytes", n)
	case 1:
		n := rng.IntN(len(src))
		return append(bytes.Clone(src), src[n:]...), "data after the end"
	}
	// The first bytes hold the magic, which the rules check.
	const magic = 7
	b := bytes.Clone(src)
	for range 1 + rng.IntN(3) {
		b[magic+rng.IntN(len(b)-magic)] ^= 1 << rng.IntN(8)
	}
	return b, "bits changed"
}
