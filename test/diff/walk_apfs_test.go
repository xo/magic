package diff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"testing"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// TestWalkAPFS changes bytes of the APFS container apfs-4.bin, which the
// tests of walk/format/disk wrote, and compares the files of the walker with
// what binwalk-ng writes, which runs 7z. Half of the containers have a wrong
// checksum. The others have a new one, so that 7z reads the changed field. It
// skips without 7z.
func TestWalkAPFS(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	const (
		each  = 60
		block = 4096
	)
	orig, err := os.ReadFile("../corpus/testdata/walk/apfs-4.bin")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	inputs := []corpus.Input{{Name: "plain", Data: orig}}
	change := func(name string, sign bool, at int, data ...byte) {
		b := bytes.Clone(orig)
		copy(b[at:], data)
		if n := at / block * block; sign {
			binary.LittleEndian.PutUint64(b[n:], fletcher(b[n:n+block]))
		}
		inputs = append(inputs, corpus.Input{Name: name, Data: b})
	}
	change("no volume", true, 180, 0)
	change("many volumes", true, 180, 101)
	change("object map of the container", true, 160, 1)
	change("block count", true, 40, 5)
	rng := rand.New(rand.NewPCG(0x61706673, 0x77616c6b))
	for i := range each {
		at := rng.IntN(len(orig))
		change(fmt.Sprintf("damaged %d", i), false, at, orig[at]^1<<rng.IntN(8))
		// A field of the head of an object: its type, or the flags, the level
		// and the count of the keys of a node.
		n := rng.IntN(len(orig)/block) * block
		if at = n + 24 + rng.IntN(16); binary.LittleEndian.Uint64(orig[n:]) == fletcher(orig[n:n+block]) {
			change(fmt.Sprintf("signed %d", i), true, at, orig[at]^1<<rng.IntN(8))
		}
	}
	bw := oracle.OpenBinwalk(t)
	dir := t.TempDir()
	differ, written := 0, 0
	for i, in := range inputs {
		written += extracted(in.Data, "apfs")
		if msg := extractCompare(bw, dir, i, in, []string{"apfs"}); msg != "" {
			if differ++; differ <= 20 {
				t.Error(msg)
			}
		}
	}
	t.Logf("%d containers, %d extracted, %d differ", len(inputs), written, differ)
}

// fletcher returns the checksum of an object of APFS.
func fletcher(b []byte) uint64 {
	const m = 1<<32 - 1
	var s1, s2 uint64
	for i := 8; i < len(b); i += 4 {
		s1 = (s1 + uint64(binary.LittleEndian.Uint32(b[i:]))) % m
		s2 = (s2 + s1) % m
	}
	c1 := m - (s1+s2)%m
	return (m-(s1+c1)%m)<<32 | c1
}
