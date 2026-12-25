package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/xo/magic/internal/rules"
	embedded "github.com/xo/magic/internal/table"
)

// loadRules returns an engine with the rules that the package embeds.
var loadRules = sync.OnceValues(func() (*Engine, error) {
	t, err := embedded.Load()
	if err != nil {
		return nil, err //nolint:wrapcheck // a test prints it
	}
	return New(t), nil
})

// formFlags are the flags of the walks that a Result takes, and more, in an
// order where each form comes before and after another.
var formFlags = []Flags{
	None, MimeType, MimeEncoding, Extension, Apple, Mime,
	Extension | Continue, None | Continue, MimeType | Continue, Apple | Continue, None,
}

// checkShared compares the answers of calls that share their work with the
// answers of calls that do not.
func checkShared(t *testing.T, e *Engine, name string, data []byte, base, first Flags) {
	t.Helper()
	ctx := context.Background()
	bufs, readers := &Shared{}, &Shared{}
	defer bufs.Close()
	defer readers.Close()
	for _, f := range append([]Flags{first}, formFlags...) {
		f |= base
		want, wantErr := e.BufferContext(ctx, data, Call{Flags: f})
		got, err := e.BufferContext(ctx, data, Call{Flags: f, Shared: bufs})
		if got != want || (err == nil) != (wantErr == nil) || err != nil && err.Error() != wantErr.Error() {
			t.Errorf("%s, flags %#x after %#x: expected %q, %v, got: %q, %v", name, f, first, want, wantErr, got, err)
		}
		r := bytes.NewReader(data)
		want, wantErr = e.ReaderAtContext(ctx, r, r.Size(), Call{Flags: f, Limit: 5000})
		got, err = e.ReaderAtContext(ctx, r, r.Size(), Call{Flags: f, Limit: 5000, Shared: readers})
		if got != want || (err == nil) != (wantErr == nil) || err != nil && err.Error() != wantErr.Error() {
			t.Errorf("%s (reader), flags %#x after %#x: expected %q, %v, got: %q, %v", name, f, first, want, wantErr, got, err)
		}
	}
}

// samples returns the files of testdata.
func samples(tb testing.TB) map[string][]byte {
	tb.Helper()
	out := map[string][]byte{}
	for _, dir := range []string{"../../testdata", "../../test/corpus/testdata"} {
		names, err := os.ReadDir(dir)
		if err != nil {
			tb.Fatalf("expected no error, got: %v", err)
		}
		for _, n := range names {
			if n.IsDir() {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, n.Name()))
			if err != nil {
				tb.Fatalf("expected no error, got: %v", err)
			}
			// The rules read the start and the end.
			if len(b) > 16<<10 {
				b = append(b[:8<<10:8<<10], b[len(b)-8<<10:]...)
			}
			out[n.Name()] = b
		}
	}
	return out
}

// TestSharedGivesTheSameAnswers holds that the walks of a detection can share
// what they find (D46): each form is the one that a walk of its own gives,
// for samples, for damaged copies of them and for random bytes.
func TestSharedGivesTheSameAnswers(t *testing.T) {
	t.Parallel()
	e, err := loadRules()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	// The rule for this reads the end of the bytes, in the buffer that the
	// rule before it leaves.
	checkShared(t, e, "a zip file with data before it", prependedZip, 0, None)
	rng := rand.New(rand.NewPCG(3, 4))
	all := samples(t)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		b := all[name]
		first := formFlags[rng.IntN(len(formFlags))]
		checkShared(t, e, name, b, 0, first)
		if testing.Short() || len(b) < 2 {
			continue
		}
		switch rng.IntN(3) {
		case 0:
			checkShared(t, e, name+", cut", b[:1+rng.IntN(len(b)-1)], 0, first)
		case 1:
			c := bytes.Clone(b)
			for range 8 {
				c[rng.IntN(min(len(c), 512))] = byte(rng.Uint32())
			}
			checkShared(t, e, name+", damaged", c, 0, first)
		default:
			checkShared(t, e, name+", with Compress", b, Compress|Error, first)
		}
	}
}

// prependedZip is an empty zip file with other data before it.
var prependedZip = []byte("some data\x01PK\x05\x06" + strings.Repeat("\x00", 18))

// FuzzShared is TestSharedGivesTheSameAnswers on the inputs of the fuzzer.
func FuzzShared(f *testing.F) {
	for _, s := range []string{"#!/bin/sh\n", "PK\x05\x06\x00\x00", "GIF89a\x01\x00\x01\x00", "%!PS-Adobe\n", "a,b\n1,2\n", string(prependedZip)} {
		f.Add([]byte(s), uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, first uint8) {
		e, err := loadRules()
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		checkShared(t, e, "input", data, 0, formFlags[int(first)%len(formFlags)])
	})
}

// scribbler is a reader that keeps each buffer that it gets, and writes to
// all of it, as io.Reader and io.ReaderAt allow.
type scribbler struct {
	left  int
	bufs  [][]byte
	total int
}

func (s *scribbler) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	s.bufs = append(s.bufs, p)
	n := min(s.left, max(len(p)-3, 1))
	s.left -= n
	if s.left == 0 {
		return n, io.EOF
	}
	return n, nil
}

func (s *scribbler) ReadAt(p []byte, off int64) (int, error) {
	s.left = s.total - int(off)
	return s.Read(p)
}

// TestBuffersKeepNothing holds that a buffer that a detection gives back
// holds no byte of what it read, and that a detection that a decoder of the
// program can read keeps its buffer. It is not parallel, because another test
// could take the buffers that it reads.
func TestBuffersKeepNothing(t *testing.T) {
	const size = 100_000
	check := func(name string, bufs [][]byte, kept bool) {
		t.Helper()
		if len(bufs) == 0 {
			t.Errorf("%s: expected a read, got none", name)
		}
		for _, b := range bufs[len(bufs)-1:] {
			if got := bytes.IndexByte(b, 'x') >= 0; got != kept {
				t.Errorf("%s, a buffer of %d bytes: expected %v, got: %v", name, len(b), kept, got)
			}
		}
	}
	r := &scribbler{left: size}
	b, err := ReadAll(r, size+1)
	if err != nil || len(b) != size {
		t.Fatalf("expected %d bytes, got: %d, %v", size, len(b), err)
	}
	all := b[:cap(b)]
	Release(b)
	check("ReadAll", [][]byte{all}, false)

	e := New(&rules.Table{})
	for _, f := range []Flags{None, Compress} {
		r := &scribbler{total: size}
		sh := &Shared{}
		if _, err := e.ReaderAtContext(context.Background(), r, size, Call{Flags: f, Shared: sh}); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		sh.Close()
		check("ReaderAtContext", r.bufs, f&Compress != 0)
	}
}

// TestReadAllMatchesIO checks ReadAll against io.ReadAll of a limited reader.
func TestReadAllMatchesIO(t *testing.T) {
	t.Parallel()
	data := bytes.Repeat([]byte("0123456789"), 1000)
	for _, limit := range []int{0, 1, 511, 512, 513, 5000, 9999, 10000, 10001, 1 << 20} {
		for _, wrap := range []func(io.Reader) io.Reader{
			func(r io.Reader) io.Reader { return r }, iotest.OneByteReader, iotest.HalfReader, iotest.DataErrReader,
		} {
			want, err := io.ReadAll(io.LimitReader(wrap(bytes.NewReader(data)), int64(limit)))
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			got, err := ReadAll(wrap(bytes.NewReader(data)), limit)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("limit %d: expected %d bytes, got: %d, %v", limit, len(want), len(got), err)
			}
			Release(got)
		}
	}
	if _, err := ReadAll(iotest.ErrReader(io.ErrClosedPipe), 10); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("expected %v, got: %v", io.ErrClosedPipe, err)
	}
}
