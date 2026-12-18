//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package filesystem

import (
	"math/rand/v2"
	"slices"
	"testing"
)

// TestJFFS2Extents decodes the extents of the tests of src/compression of
// jeffers.
func TestJFFS2Extents(t *testing.T) {
	t.Parallel()
	// The LZMA stream of jeffers, with lc, lp and pb of 0 and a dictionary
	// of 8 KiB, and the LZO1X block of lzo1x_1.
	lzma := []byte{
		0x00, 0x34, 0x1a, 0x72, 0x61, 0x72, 0x04, 0x50, 0x51, 0x2e, 0x87, 0xf5, 0x04, 0x32, 0xe2,
		0x03, 0x78, 0xce, 0xca, 0x8c, 0xff, 0xff, 0xd5, 0xae, 0x00, 0x00,
	}
	lzo := []byte{
		34, 104, 101, 108, 108, 111, 44, 32, 108, 122, 111, 32, 119, 111, 114, 108, 100, 33,
		17, 0, 0,
	}
	for _, c := range []struct {
		compr   byte
		payload []byte
		exp     string
	}{
		{jffs2ComprNone, []byte("hello"), "hello"},
		{jffs2ComprCopy, []byte("hello"), "hello"},
		{jffs2ComprZero, nil, "\x00\x00\x00\x00"},
		{jffs2ComprRtime, []byte{'a', 3, 'b', 0}, "aaaab"},
		{jffs2ComprLZMA, lzma, "hello jffs2 lzma"},
		{jffs2ComprLZMANoSize, append([]byte{0x00, 0x00, 0x20, 0x00, 0x00}, lzma...), "hello jffs2 lzma"},
		{jffs2ComprLZO, lzo, "hello, lzo world!"},
	} {
		x := &jffs2Extractor{}
		n := &jffs2Inode{compr: c.compr, payload: c.payload, dsize: uint32(len(c.exp))}
		got, err := x.extent(n, len(c.exp))
		if err != nil {
			t.Errorf("compression %d: expected no error, got: %v", c.compr, err)
			continue
		}
		if string(got) != c.exp {
			t.Errorf("compression %d: expected %q, got: %q", c.compr, c.exp, got)
		}
		// A size of one byte more than the stream gives fails.
		if c.compr == jffs2ComprZero {
			continue
		}
		n.dsize++
		if got, err := x.extent(n, len(c.exp)); err == nil {
			t.Errorf("compression %d, dsize %d: expected an error, got: %q", c.compr, n.dsize, got)
		}
	}
}

// TestJFFS2Stale compares jffs2Stale with a model that checks each byte, as
// the test of stale_extents of jeffers does.
func TestJFFS2Stale(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	for range 500 {
		nodes := make([]*jffs2Inode, rng.IntN(9))
		for i := range nodes {
			nodes[i] = &jffs2Inode{version: rng.Uint32N(4), offset: rng.Uint32N(20), dsize: rng.Uint32N(12), off: i*7 + rng.IntN(3)}
		}
		slices.SortStableFunc(nodes, func(a, b *jffs2Inode) int {
			if a.version != b.version {
				return int(a.version) - int(b.version)
			}
			return a.off - b.off
		})
		size := uint64(rng.IntN(24))
		exp := make([]bool, len(nodes))
		for i, n := range nodes {
			if n.dsize == 0 {
				continue
			}
			start, end := uint64(n.offset), min(uint64(n.offset)+uint64(n.dsize), size)
			exp[i] = true
			for b := start; b < end; b++ {
				covered := false
				for _, m := range nodes[i+1:] {
					if m.dsize > 0 && uint64(m.offset) <= b && b < min(uint64(m.offset)+uint64(m.dsize), size) {
						covered = true
					}
				}
				exp[i] = exp[i] && covered
			}
		}
		if got := jffs2Stale(nodes, size); !slices.Equal(got, exp) {
			t.Fatalf("size %d: expected %v, got: %v", size, exp, got)
		}
	}
}
