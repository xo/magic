//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package filesystem

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/xo/magic/walk"
)

// TestSquashFSTables changes one byte of the superblock of an image of 4.0,
// and holds which changes stop sasquatch. The expected values are what
// sasquatch 4.5.1 does with each image. The image is compressed with gzip, and
// it has 14 inodes, 1 fragment, 4 ids and no table of xattrs.
func TestSquashFSTables(t *testing.T) {
	t.Parallel()
	img, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "corpus", "testdata", "walk", "squashfs-v4-1.bin"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, test := range []struct {
		name string
		at   int
		b    byte
		ok   bool
	}{
		{"the image", 0, 'h', true},
		{"one inode more than the image has", 4, 15, true},
		{"one inode less than the image has", 4, 13, false},
		{"no fragment", 16, 0, false},
		{"another log of the block size", 22, 16, false},
		{"the flag of a check", 24, 0xC4, false},
		{"the flag of no fragments", 24, 0xD0, true},
		{"the flag of options, with no options", 25, 0x04, false},
		{"one id more than the image has", 26, 5, false},
		{"minor version 1", 30, 1, false},
		{"a high byte of the root inode", 38, 1, true},
		{"the table of ids", 48, 0x88, false},
		{"the table of xattrs", 56, 0xFE, false},
		{"the table of fragments", 80, 0x44, false},
		{"the table of inode numbers", 88, 0x7A, false},
	} {
		data := slices.Clone(img)
		data[test.at] = test.b
		var names []string
		for e, err := range walk.WalkBytes(context.Background(), data, walk.WithFormats("squashfs")) {
			if err != nil {
				t.Fatalf("%s: expected no error, got: %v", test.name, err)
			}
			for m, err := range e.Members(context.Background()) {
				if err == nil {
					names = append(names, m.Name)
				}
			}
		}
		if ok := slices.Contains(names, "squashfs-root"); ok != test.ok {
			t.Errorf("%s: expected files %t, got: %q", test.name, test.ok, names)
		}
	}
}

// FuzzSquashFS extracts hostile images of 4.0. The tables of one seed are
// stored, so that the fuzzer can change them.
func FuzzSquashFS(f *testing.F) {
	for _, name := range []string{"squashfs-v4-1.bin", "squashfs-v4-3.bin"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "corpus", "testdata", "walk", name))
		if err != nil {
			f.Fatalf("expected no error, got: %v", err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		start := time.Now()
		for e, err := range walk.WalkBytes(context.Background(), data, walk.WithFormats("squashfs"), walk.WithMaxOutput(16<<20)) {
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			for _, err := range e.Members(context.Background()) {
				_ = err // a hostile image does not have to extract
			}
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("expected at most 5s, got: %v", d)
		}
	})
}
