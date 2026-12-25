package diff

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// lzmaFiles writes the files that TestWalkDamagedLZMA packs: text, noise,
// data that the filters of code change, and an empty file.
func lzmaFiles(t *testing.T, dir string) {
	t.Helper()
	rng := rand.New(rand.NewPCG(3, 4))
	var text strings.Builder
	for text.Len() < 150000 {
		fmt.Fprintf(&text, "%d words of %x\n", rng.IntN(1000), rng.IntN(1<<20))
	}
	noise := make([]byte, 60000)
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	marks := []byte{0xE8, 0xE9, 0x00, 0xFF, 0xEB, 0xF0, 0xF8, 0x94, 0x90, 0x48, 0x40, 0x7F, 0x10, 0x0F, 0x80}
	code := make([]byte, 100000)
	for i := range code {
		if code[i] = marks[rng.IntN(len(marks))]; i > 100 && rng.IntN(4) != 0 {
			code[i] = code[i-100]
		}
	}
	for name, b := range map[string][]byte{"a.txt": []byte(text.String()), "b.bin": code, "c.dat": noise, "d.none": nil} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
}

// TestWalkDamagedLZMA packs files with 7z and xz, with each method that uses
// LZMA and each filter, damages or cuts the data, and compares the files of
// the walker with what binwalk-ng writes. binwalk-ng runs 7z on both formats,
// and 7z writes what it decoded before the fault. It skips without 7z or xz.
func TestWalkDamagedLZMA(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"7z", "xz"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("no %s: install p7zip and xz", p)
		}
	}
	const each = 8
	bw := oracle.OpenBinwalk(t)
	src, dst := t.TempDir(), t.TempDir()
	lzmaFiles(t, src)
	run := func(name string, args ...string) []byte {
		cmd := exec.Command(name, args...)
		cmd.Dir = src
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %q: expected no error, got: %v", name, args, err)
		}
		return out
	}
	files := map[string][]byte{}
	for name, args := range map[string][]string{
		"lzma": {"-m0=lzma"}, "lzma2": {"-m0=lzma2"}, "blocks": {"-m0=lzma2:d64k:c100k"}, "props": {"-m0=lzma:lc=0:lp=2:pb=0:d64k"},
		"split": {"-m0=lzma2", "-ms=off"}, "bcj": {"-m0=bcj", "-m1=lzma"}, "bcj lzma2": {"-m0=bcj", "-m1=lzma2:d64k"}, "arm": {"-m0=arm", "-m1=lzma"},
		"ppc": {"-m0=ppc", "-m1=lzma2"}, "ia64": {"-m0=ia64", "-m1=lzma"}, "arm64": {"-m0=arm64", "-m1=lzma2"},
		"delta": {"-m0=delta:3", "-m1=lzma"}, "bcj2": {"-m0=bcj2", "-m1=lzma", "-m2=lzma", "-m3=lzma", "-mb0:1", "-mb0s1:2", "-mb0s2:3"},
		"deflate": {"-m0=deflate"}, "bzip2": {"-m0=bzip2"}, "ppmd": {"-m0=ppmd"},
	} {
		p := filepath.Join(dst, name+".7z")
		run("7z", slices.Concat([]string{"a", "-mhc=off"}, args, []string{p, "a.txt", "b.bin", "c.dat", "d.none"})...)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		files["7zip "+name] = b
	}
	for name, args := range map[string][]string{
		"plain": nil, "blocks": {"--block-size=30000"}, "sizes": {"-T2", "--block-size=40000"}, "none": {"--check=none"},
		"sha256": {"--check=sha256", "--block-size=50000"}, "x86": {"--x86", "--lzma2"}, "arm64": {"--arm64", "--lzma2"},
		"three": {"--armthumb=start=8", "--delta=dist=2", "--lzma2=dict=64KiB"}, "noise": nil,
	} {
		file := "b.bin"
		if name == "noise" {
			file = "c.dat"
		}
		files["xz "+name] = run("xz", slices.Concat([]string{"-c", "-T1"}, args, []string{file})...)
	}
	files["xz streams"] = slices.Concat(files["xz x86"], make([]byte, 8), files["xz plain"])

	rng := rand.New(rand.NewPCG(0x6c7a6d61, 0x77616c6b))
	dir := t.TempDir()
	differ, written, count := 0, 0, 0
	for _, name := range sortedNames(files) {
		format, _, _ := strings.Cut(name, " ")
		for i := range each {
			b := slices.Clone(files[name])
			at := rng.IntN(len(b)-32) + 32
			if i%5 == 4 {
				at = 32 + rng.IntN(100)
			}
			if format == "xz" && i%3 == 0 {
				b = b[:at]
			} else {
				b[at] ^= 1 << rng.IntN(8)
			}
			written += extracted(b, format)
			msg := extractCompare(bw, dir, count, corpus.Input{Name: fmt.Sprintf("%s %d", name, i), Data: b}, []string{format})
			if msg != "" {
				if differ++; differ <= 20 {
					t.Error(msg)
				}
			}
			count++
		}
	}
	t.Logf("%d damaged files, %d extracted, %d differ", count, written, differ)
}
