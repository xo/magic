package blake2sp

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

// golden holds hashes that blake2s_simd, the library of rars, gives for
// pattern(size).
var golden = []struct {
	size int
	sum  string
}{
	{0, "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"},
	{1, "a6b9eecc25227ad788c99d3f236debc8da408849e9a5178978727a81457f7239"},
	{63, "1024c940be7341449b5010522b509f65bbdc1287b455c2bb7f72b2c92fd0d189"},
	{64, "52603b6cbfad4966cb044cb267568385cf35f21e6c45cf30aed19832cb51e9f5"},
	{65, "fff24d3cc729d395daf978b0157306cb495797e6c8dca1731d2f6f81b849baae"},
	{127, "a626543c271fccc3e4450b48d66bc9cbdeb25e5d077a6213cd90cbbd0fd22076"},
	{511, "8e1e8ee1ffa0a01028fff3bff0ae9df2565a82e55a04e9541bb78b9c4778336f"},
	{512, "8d9e357863298dd8364b7caf4234317f8a49f180d788b7abffb521925f1e1ff1"},
	{513, "8a4bc3330497e681f15daf24fc496044a1c32bf0a837a210399e1ae4af7e92be"},
	{1023, "0db3cb64828effe5b2aa6be5e865121f03226cca6423b8841b1019cfad09ac09"},
	{1024, "48467549502e2d3f422870bfb1d09bce71a065735763bf654582cf46a5112793"},
	{1025, "04e03e65b8f19a5f46288802b2a515bab73363262caa300ae75c0eb29c016e5a"},
	{4097, "055d3f5f5440fe6c8dd0dcceb503b93caa03a533b71b1e47b4fdcb5577b8762a"},
	{65535, "ab141a58697b388f28149af484e466beea9f28dbd5aed8e649f02fa8d0afcb0d"},
	{65536, "f31ebaad05d2ead9e476110facfaaf38141a58d53da972a09be1d9e22e0a94ad"},
	{65537, "60e42e849f6f22218ae9faeb17cf9eaf00fd9bc140a4b392109d6378557a4192"},
	{1048576, "65f05ea2b52b252474eadbcc69d159009c3b7b98e2c630a3056561269d78656e"},
}

func pattern(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func TestSum256(t *testing.T) {
	t.Parallel()
	for _, tt := range golden {
		if sum := Sum256(pattern(tt.size)); hex.EncodeToString(sum[:]) != tt.sum {
			t.Errorf("size %d: expected %s, got: %x", tt.size, tt.sum, sum)
		}
	}
	const abc = "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5"
	if sum := Sum256([]byte("abc")); hex.EncodeToString(sum[:]) != abc {
		t.Errorf("expected %s, got: %x", abc, sum)
	}
}

func TestWriteInPieces(t *testing.T) {
	t.Parallel()
	for _, tt := range golden {
		data := pattern(tt.size)
		for _, piece := range []int{31, 64, 65, 448, 449, 511, 512, 513, 960, 961, 1024, 4097, 65536} {
			h := New()
			for rest := data; len(rest) > 0; {
				n, err := h.Write(rest[:min(piece, len(rest))])
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				rest = rest[n:]
			}
			if sum := hex.EncodeToString(h.Sum(nil)); sum != tt.sum {
				t.Errorf("size %d in pieces of %d: expected %s, got: %s", tt.size, piece, tt.sum, sum)
			}
		}
	}
}

func TestSumKeepsState(t *testing.T) {
	t.Parallel()
	data := pattern(3000)
	h := New()
	for i := range data {
		sum := Sum256(data[:i])
		if got := h.Sum([]byte("x")); !bytes.Equal(got[1:], sum[:]) || got[0] != 'x' {
			t.Fatalf("size %d: expected %x, got: %x", i, sum, got)
		}
		_, _ = h.Write(data[i : i+1])
	}
	h.Reset()
	if got, empty := h.Sum(nil), Sum256(nil); !bytes.Equal(got, empty[:]) {
		t.Errorf("expected %x, got: %x", empty, got)
	}
}

func BenchmarkWrite(b *testing.B) {
	for _, size := range []int{1 << 10, 1 << 16} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			data := pattern(size)
			h := New()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				_, _ = h.Write(data)
			}
		})
	}
}
