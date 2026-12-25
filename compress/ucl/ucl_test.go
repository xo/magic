package ucl

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/bits"
	"math/rand/v2"
	"testing"
)

// vectors are the hexadecimal digits of data, and of the block that the
// reference compressor of UCL makes of it. They are a part of
// tests/common/ucl_oracle.rs of the crate qnx-ifs 0.2.0, which is under the
// MIT license, in LICENSE.
var vectors = [][2]string{
	{"a5", "80a5000000000240ff"},
	{"a5a3c49888cd9da9a7", "ffa5a3c49888cd9da980a7000000000240ff"},
	{"a5a3c49888cd9da9a791f8f8a095c6e9929dc994bfbe8ca1d6d1e8f984fbfaacc7", "ffa5a3c49888cd9da9ffa791f8f8a095c6e9ff929dc994bfbe8ca1ffd6d1e8f984fbfaac80c7000000000240ff"},
	{"aa", "80aa000000000240ff"},
	{"aaaaaaaaaaaaaaaaaa", "90aac0000000000120ff"},
	{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "92aa8c000000000012ff"},
	{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "92aa0040000000000120ff"},
	{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "92aaaa30000000000048ff"},
	{"71", "8071000000000240ff"},
	{"716e782d6966706174", "ff716e782d696670618074000000000240ff"},
	{"716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69", "ff716e782d69667061fd747465726e2d800d20000000000090ff"},
	{"716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e", "ff716e782d69667061fd747465726e2d840d16000000000009ff"},
	{"716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69667061747465726e2d716e782d69", "ff716e782d69667061fd747465726e2d950d0080000000000240ff"},
	{"00", "8000000000000240ff"},
}

func unhex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	return b
}

// nrv2b is a small compressor of NRV2B for the tests. It finds each match by
// the last place of its first 3 bytes, and by the distance of the last match.
func nrv2b(data []byte) []byte {
	var out []byte
	slot, left := 0, 0
	bit := func(v int) {
		if left == 0 {
			slot, left = len(out), 8
			out = append(out, 0)
		}
		left--
		out[slot] |= byte(v&1) << left
	}
	// number writes the bits of v after the first one. Each has a flag bit,
	// which is 1 at the last one.
	number := func(v int) {
		for i := bits.Len(uint(v)) - 2; i >= 0; i-- {
			bit(v >> i)
			if i == 0 {
				bit(1)
			} else {
				bit(0)
			}
		}
	}
	match := func(i, dist int) int {
		n := 0
		for dist <= i && i+n < len(data) && data[i+n] == data[i+n-dist] {
			n++
		}
		return n
	}
	seen := map[[3]byte]int{}
	last := 1
	for i := 0; i < len(data); {
		dist, n := last, match(i, last)
		if i+3 <= len(data) {
			key := [3]byte(data[i:])
			if j, ok := seen[key]; ok && match(i, i-j) > n+1 {
				dist, n = i-j, match(i, i-j)
			}
			seen[key] = i
		}
		size := n - 1
		if dist > 0x0D00 {
			size--
		}
		if size < 1 {
			bit(1)
			out = append(out, data[i])
			i++
			continue
		}
		bit(0)
		if dist == last {
			number(2)
		} else {
			number((dist-1)>>8 + 3)
			out = append(out, byte(dist-1))
			last = dist
		}
		if size <= 3 {
			bit(size >> 1)
			bit(size)
		} else {
			bit(0)
			bit(0)
			number(size - 2)
		}
		i += n
	}
	bit(0)
	number(0xFFFFFF + 3)
	return append(out, 0xFF)
}

// samples returns data for the compressor: no bytes, one byte, runs, text,
// noise, and matches at each kind of distance.
func samples() [][]byte {
	rng := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 70<<10)
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	text := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog.\n"), 300)
	far := append(bytes.Clone(noise), noise[:500]...)
	for range 200 {
		at, n := rng.IntN(len(noise)), 3+rng.IntN(40)
		far = append(far, noise[at:min(at+n, len(noise))]...)
	}
	return [][]byte{
		nil, {1}, bytes.Repeat([]byte{0}, 5), bytes.Repeat([]byte{7}, 100000),
		bytes.Repeat([]byte("ab"), 999), text, noise[:3000], far,
	}
}

func TestDecodeNRV2BVectors(t *testing.T) {
	t.Parallel()
	for i, v := range vectors {
		exp, block := unhex(t, v[0]), unhex(t, v[1])
		got, err := DecodeNRV2B(nil, block, len(exp))
		if err != nil {
			t.Errorf("%d: expected no error, got: %v", i, err)
		}
		if !bytes.Equal(got, exp) {
			t.Errorf("%d: expected %x, got: %x", i, exp, got)
		}
	}
}

func TestDecodeNRV2B(t *testing.T) {
	t.Parallel()
	for i, exp := range samples() {
		block := nrv2b(exp)
		got, err := DecodeNRV2B([]byte("before"), block, len(exp))
		if err != nil {
			t.Errorf("%d: expected no error, got: %v", i, err)
		}
		if string(got) != "before"+string(exp) {
			t.Errorf("%d: expected %d bytes of the data after dst, got: %d", i, len(exp), len(got)-6)
		}
		// Each limit under the size gives the bytes up to the limit.
		for _, limit := range []int{-1, 0, 1, 4, len(exp) / 2, len(exp) - 1} {
			if max(limit, 0) >= len(exp) {
				continue
			}
			got, err := DecodeNRV2B(nil, block, limit)
			if !errors.Is(err, ErrLimit) {
				t.Errorf("%d: expected ErrLimit for a limit of %d, got: %v", i, limit, err)
			}
			if !bytes.Equal(got, exp[:max(limit, 0)]) {
				t.Errorf("%d: expected the first %d bytes, got: %d", i, limit, len(got))
			}
		}
		// A block that is cut has no end.
		for _, n := range []int{0, 1, len(block) / 2, len(block) - 1} {
			got, err := DecodeNRV2B(nil, block[:n], len(exp))
			if !errors.Is(err, ErrCorrupt) {
				t.Errorf("%d: expected ErrCorrupt for %d bytes of %d, got: %v", i, n, len(block), err)
			}
			if !bytes.HasPrefix(exp, got) {
				t.Errorf("%d: expected the start of the data, got: %d other bytes", i, len(got))
			}
		}
	}
}

func TestDecodeNRV2BCorrupt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, block string
	}{
		// A flag bit of 0, the number 2, which repeats the distance of 1, and
		// a length of 1, before any byte.
		{"match before the start", "2800"},
		{"distance over the largest", "00000000000000000000"},
		{"bytes after the end", "80a5000000000240ff00"},
	}
	for _, test := range tests {
		if _, err := DecodeNRV2B([]byte("before"), unhex(t, test.block), 100); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: expected ErrCorrupt, got: %v", test.name, err)
		}
	}
}

func FuzzDecodeNRV2B(f *testing.F) {
	for _, v := range vectors {
		f.Add(unhex(f, v[1]), 300)
	}
	for _, b := range samples()[:6] {
		f.Add(nrv2b(b), 200)
	}
	f.Fuzz(func(t *testing.T, src []byte, limit int) {
		limit = min(limit, 1<<20)
		got, err := DecodeNRV2B([]byte("before"), src, limit)
		if len(got)-6 > max(limit, 0) || !bytes.HasPrefix(got, []byte("before")) {
			t.Errorf("expected at most %d bytes after dst, got: %d", limit, len(got)-6)
		}
		if err != nil && !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrLimit) {
			t.Errorf("expected ErrCorrupt or ErrLimit, got: %v", err)
		}
		if len(src) > 4096 {
			return
		}
		// The data itself makes a block that decodes.
		if got, err := DecodeNRV2B(nil, nrv2b(src), len(src)); err != nil || !bytes.Equal(got, src) {
			t.Errorf("expected the data without an error, got: %d bytes of %d, %v", len(got), len(src), err)
		}
	})
}
