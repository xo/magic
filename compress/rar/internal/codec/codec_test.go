package codec_test

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"testing"
	"testing/iotest"

	"github.com/xo/magic/compress/rar/internal/codec"
	"github.com/xo/magic/compress/rar/internal/pack50"
)

// packed keeps the packed data of members.
type packed struct{ members [][]byte }

func (p *packed) Write(i int, b []byte) error {
	p.members[i] = append(p.members[i], b...)
	return nil
}

func (p *packed) Close(int, pack50.Result) error { return nil }

// pack packs members, solid ones so that none of them is stored.
func pack(t testing.TB, members ...[]byte) ([][]byte, int64) {
	t.Helper()
	sizes := make([]int64, len(members))
	for i, m := range members {
		sizes[i] = int64(len(m))
	}
	k, err := pack50.New(pack50.Options{Level: pack50.DefaultLevel, Solid: true}, sizes)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	p := &packed{members: make([][]byte, len(members))}
	open := func(i int) (io.Reader, error) { return bytes.NewReader(members[i]), nil }
	if err := k.Pack(open, p); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return p.members, k.Dict()
}

// sample gives text, a table and code for x86, which take each filter.
func sample() []byte {
	var b []byte
	for i := range 4000 {
		b = append(b, "the window "[i%11:]...)
		b = append(b, 0xe8, byte(i*7), byte(i>>5), 0, 0)
	}
	for i := range 20000 {
		b = append(b, byte(i*i/900), byte(i/3))
	}
	return b
}

func TestDecoder50(t *testing.T) {
	t.Parallel()
	members := [][]byte{sample(), sample()[3000:9000], []byte("x")}
	data, dict := pack(t, members...)
	d := new(codec.Decoder50)
	for i, m := range members {
		for _, wrap := range []func(io.Reader) io.Reader{nil, iotest.OneByteReader} {
			if wrap != nil && i != 0 {
				continue // Only the first member can be read again.
			}
			src := io.Reader(bytes.NewReader(data[i]))
			if wrap != nil {
				src = wrap(src)
				d = new(codec.Decoder50)
			}
			if err := d.Reset(src, codec.Params50{Size: int64(len(m)), Dict: dict, Solid: i > 0}); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			got, err := io.ReadAll(d)
			if err != nil || !bytes.Equal(got, m) {
				t.Errorf("member %d: expected its %d bytes, got: %d, %v", i, len(m), len(got), err)
			}
		}
	}
}

func TestDecoder50Cut(t *testing.T) {
	t.Parallel()
	data, dict := pack(t, sample())
	d := new(codec.Decoder50)
	for n := 0; n < len(data[0])-8; n += 97 {
		if err := d.Reset(bytes.NewReader(data[0][:n]), codec.Params50{Size: int64(len(sample())), Dict: dict}); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := io.Copy(io.Discard, d); !errors.Is(err, codec.ErrCorrupt) && !d.EndedEarly() {
			t.Errorf("%d bytes: expected %v, got: %v", n, codec.ErrCorrupt, err)
		}
	}
}

// TestDecoder50Memory declares a large dictionary for a small member (D74). It
// does not run beside the other tests, because it counts what they allocate.
func TestDecoder50Memory(t *testing.T) { //nolint:paralleltest // see above
	data, _ := pack(t, sample())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	d := new(codec.Decoder50)
	if err := d.Reset(bytes.NewReader(data[0]), codec.Params50{Size: int64(len(sample())), Dict: 1 << 30}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err := io.Copy(io.Discard, d); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
		t.Errorf("expected at most 8 MiB, got: %d bytes", got)
	}
}

func FuzzDecoder50(f *testing.F) {
	data, _ := pack(f, sample())
	f.Add(data[0], uint16(9999), false)
	f.Add(data[0][:len(data[0])/2], uint16(100), true)
	f.Fuzz(func(t *testing.T, b []byte, size uint16, v7 bool) {
		d := new(codec.Decoder50)
		for i, solid := range []bool{false, true} {
			p := codec.Params50{Size: int64(size) << 4, Dict: 1 << 17, V7: v7, Solid: solid}
			if err := d.Reset(bytes.NewReader(b), p); err != nil {
				return
			}
			n, err := io.Copy(io.Discard, d)
			if n > p.Size {
				t.Fatalf("member %d: expected at most %d bytes, got: %d", i, p.Size, n)
			}
			if err != nil && !errors.Is(err, codec.ErrCorrupt) {
				t.Fatalf("expected %v, got: %v", codec.ErrCorrupt, err)
			}
		}
	})
}
