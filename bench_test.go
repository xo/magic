package magic

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkDetect times the public API on the sample files. Each call walks
// the rules once for each form of the Result (D46), and the walks share what
// they find.
func BenchmarkDetect(b *testing.B) {
	for _, name := range []string{"gif.gif", "utf8.txt", "fb2.fb2", "xlsx.xlsx", "tar.tar", "doc.doc"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			b.Fatal(err)
		}
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Detect(context.Background(), data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkLarge times each entry that reads its input into a buffer, on
// 8 MiB of zeros, which is more than the limit.
func BenchmarkLarge(b *testing.B) {
	data := make([]byte, 8<<20)
	name := filepath.Join(b.TempDir(), "large")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		b.Fatal(err)
	}
	for _, bench := range []struct {
		name   string
		detect func(context.Context) (Result, error)
	}{
		{"file", func(ctx context.Context) (Result, error) { return DetectFile(ctx, name) }},
		{"reader", func(ctx context.Context) (Result, error) { return DetectReader(ctx, bytes.NewReader(data)) }},
		{"readerat", func(ctx context.Context) (Result, error) {
			return DetectReaderAt(ctx, bytes.NewReader(data), int64(len(data)))
		}},
	} {
		b.Run(bench.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := bench.detect(context.Background()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
