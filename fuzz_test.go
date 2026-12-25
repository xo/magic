package magic

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/xo/magic/compress/bzip2"
)

// fuzzOptions returns the options whose bit is set in bits. The option of
// the limit takes the last bits.
func fuzzOptions(bits uint32) []Option {
	var opts []Option
	for i, o := range []Option{
		WithAll(), WithDecompress(), WithUncompressNoReport(), WithErrors(), WithRaw(), WithExtraRules(),
	} {
		if bits&(1<<i) != 0 {
			opts = append(opts, o)
		}
	}
	bits >>= 6
	for c := CheckCompress; c <= CheckSIMH; c++ {
		if bits&(1<<c) != 0 {
			opts = append(opts, WithoutCheck(c))
		}
	}
	bits >>= CheckSIMH + 1
	if bits&1 != 0 {
		opts = append(opts, WithLimit(int(bits>>1)))
	}
	return opts
}

// FuzzDetect identifies hostile data with each set of options. It fails on
// a panic, on a detection that takes long, on data that changed, and when
// Detect and DetectReader do not agree. Run it longer with this command:
//
//	go test -fuzz FuzzDetect -fuzztime 10m -fuzzminimizetime 1x .
func FuzzDetect(f *testing.F) {
	paths, err := filepath.Glob(filepath.Join("testdata", "*"))
	if err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	for _, p := range paths {
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatalf("expected no error, got: %v", err)
		}
		f.Add(b, uint32(0))
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte("GIF89a\x01\x00\x01\x00")); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	if err := w.Close(); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	// Bits 1 and 2 are the options that decompress.
	f.Add(buf.Bytes(), uint32(1<<1))
	f.Add(buf.Bytes(), uint32(1<<2|1<<3))
	f.Add([]byte("BZh91AY&SY\x00\x00\x00\x00"), uint32(1<<1))
	f.Add([]byte("<FictionBook xmlns=\"http://www.gribuser.ru/xml/fictionbook/2.0\">"), uint32(1<<5))
	f.Fuzz(func(t *testing.T, data []byte, bits uint32) {
		ctx := context.Background()
		opts := fuzzOptions(bits)
		in := bytes.Clone(data)
		start := time.Now()
		r, err := Detect(ctx, data, opts...)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("expected an answer in 5s, got one after: %v", d)
		}
		if !bytes.Equal(in, data) {
			t.Errorf("expected the same data after a detection, got other data")
		}
		s, serr := DetectReader(ctx, bytes.NewReader(data), opts...)
		if r.MIME != s.MIME || r.Description != s.Description || (err == nil) != (serr == nil) {
			t.Errorf("expected %q, %q, %v from the reader, got: %q, %q, %v", r.MIME, r.Description, err, s.MIME, s.Description, serr)
		}
	})
}
