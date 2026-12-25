package diff

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// toolCopies is the number of damaged copies that a test gives to
// compareBinwalk for each image.
const toolCopies = 8

// compareBinwalk compares the files of format in data with those of
// binwalk-ng, which runs a program. It then does the same for damaged copies
// of data: each has up to 3 other bytes, and in one half of the copies they
// are in the first 8 KiB from start, where most formats keep their headers. It
// does nothing when binwalk-ng or its program is not installed.
func compareBinwalk(t *testing.T, data []byte, format string, start, copies int) {
	t.Helper()
	if _, err := os.Stat(oracle.BinwalkPath()); err != nil {
		return
	}
	if _, err := exec.LookPath(external[format]); err != nil {
		return
	}
	bw := oracle.OpenBinwalk(t)
	dir := t.TempDir()
	rng := rand.New(rand.NewPCG(uint64(len(data)), uint64(start)))
	for i := range copies + 1 {
		in := corpus.Input{Name: format, Data: data}
		if i > 0 {
			in = corpus.Input{Name: fmt.Sprintf("%s~%d", format, i), Data: slices.Clone(data)}
			n := len(data) - start
			if i%2 == 0 {
				n = min(n, 8<<10)
			}
			for range 1 + rng.IntN(3) {
				in.Data[start+rng.IntN(n)] = byte(rng.Uint32())
			}
		}
		if msg := extractCompare(bw, dir, i, in, []string{format}); msg != "" {
			t.Error(msg)
		}
	}
}
