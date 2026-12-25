package rar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// open reads the headers of volumes.
func open(volumes [][]byte, o *ReaderOptions) (*Reader, error) {
	if len(volumes) == 1 {
		return NewReader(bytes.NewReader(volumes[0]), int64(len(volumes[0])), o)
	}
	v := make([]Volume, len(volumes))
	for i, b := range volumes {
		v[i] = Volume{R: bytes.NewReader(b), Size: int64(len(b))}
	}
	return NewVolumeReader(v, o)
}

// readFile gives the data of a file.
func readFile(f *File) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	return b, errors.Join(err, r.Close())
}

func readTestdata(t testing.TB, names ...string) [][]byte {
	t.Helper()
	volumes := make([][]byte, 0, len(names))
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		volumes = append(volumes, b)
	}
	return volumes
}

// list gives a line for each file: the name, the size, the checksum of the
// data, and the level.
func list(r *Reader) (string, error) {
	var b strings.Builder
	for _, f := range r.Files {
		fmt.Fprintf(&b, "%s", f.Name)
		switch {
		case f.Dir:
			b.WriteString(" dir")
		case f.Linkname != "":
			fmt.Fprintf(&b, " link %s", f.Linkname)
		default:
			data, err := readFile(f)
			if err != nil {
				return "", fmt.Errorf("%s: %w", f.Name, err)
			}
			fmt.Fprintf(&b, " %d %s m%d", len(data), digest(data), f.Method)
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// TestReadRARLAB reads the archives in testdata. The expected digests are those
// of the output of rars.
func TestReadRARLAB(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		files    string
		password string
		format   Format
		comment  string
		list     string
	}{
		{"rar14-comment.rar", "", RAR13, "This is the archive comment.\r\n", "HELLO.TXT 25 f6f9317e7e0a26ac m0\n"},
		{"rar14-password.rar", "password", RAR13, "", "README 1514 c676bb3ef0a3a7c4 m3\n"},
		{"rar250-recovery.rar", "", RAR20, "", "TEST.TXT 51 0de3f428f0be7983 m0\n"},
		{"rar250-solid.rar", "", RAR20, "", "SOLID1.TXT 15840 728a75735f7b98ed m5\nSOLID2.TXT 13800 548a9e748a8a7ced m5\n"},
		{"rar300-compressed-text.rar", "", RAR29, "", "text.txt 2400 2397d3a533cf0ff3 m3\n"},
		{"rar300-ppmd.rar", "", RAR29, "", "escape_64k.bin 65536 e8f80cf2cb3f7345 m5\n"},
		{"rar300-rarvm-delta-4ch.rar", "", RAR29, "", "delta_4ch_ramp.bin 262144 6cfed042719f3b10 m5\n"},
		{"rar300-rarvm-rgb-gradient.rar", "", RAR29, "", "rgb_gradient_24bit.bmp 196662 211a7a298a4b9eb8 m5\n"},
		{"rar300-rarvm-x86-e8e9.rar", "", RAR29, "", "x86_e8e9_stream.bin 196608 5bf15ef0f2df7c77 m5\n"},
		{"rar300-with-comment.rar", "", RAR29, "This is the archive comment.\n", "hello.txt 30 71c66fb47aa972a4 m0\n"},
		{"rar420-headers.rar", "password", RAR29, "", "hello.txt 30 71c66fb47aa972a4 m3\n"},
		{"rar420-times.rar", "", RAR29, "", "hello.txt 30 71c66fb47aa972a4 m0\n"},
		{"rar5-filter-delta.rar", "", RAR50, "", "delta_4ch_ramp.bin 262144 6cfed042719f3b10 m5\n"},
		{"rar5-filter-e8e9.rar", "", RAR50, "", "x86_e8e9_stream.bin 196608 5bf15ef0f2df7c77 m5\n"},
		{"rar5-flat-links.rar", "", RAR50, "", "c/target.txt 7 c97ecfda4d205190 m0\nlocal.txt 6 efb83f2a277e9f49 m0\nb/hard.txt link c/target.txt\nb/copy.txt link c/target.txt\na/abs.txt link /etc/hosts\na/sym.txt link ../c/target.txt\na/near.txt link local.txt\nc dir\nb dir\na dir\n"},
		{"rar5-header-encrypted-comment.rar", "password", RAR50, "Encrypted archive comment fixture.\n\x00\x00\x00\x00\x00\x06\x00\n\x00\x13\x00u\x80", "hello.txt 40 157212d7a18430d5 m3\n"},
		{"rar5-volumes.part1.rar rar5-volumes.part2.rar rar5-volumes.part3.rar", "password", RAR50, "", "payload.bin 5000 126c0f57c3c54fd3 m0\n"},
		{"rar723-comment.rar", "", RAR50, "rars preservation fixture\n", "first.txt 2999 094d34f9efe9dc57 m3\nsecond.txt 1999 4a45ddb2c0eb0676 m3\n"},
	} {
		t.Run(test.files, func(t *testing.T) {
			t.Parallel()
			r, err := open(readTestdata(t, strings.Fields(test.files)...), &ReaderOptions{Password: test.password})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if r.Format != test.format {
				t.Errorf("expected format %d, got: %d", test.format, r.Format)
			}
			comment, err := r.ReadComment()
			if err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
			if comment != test.comment {
				t.Errorf("expected comment %q, got: %q", test.comment, comment)
			}
			got, err := list(r)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if got != test.list {
				t.Errorf("expected files %q, got: %q", test.list, got)
			}
		})
	}
}

func TestReadHeader(t *testing.T) {
	t.Parallel()
	r, err := open(readTestdata(t, "rar420-times.rar"), nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	f := r.Files[0]
	// The time has a fraction in a record of its own.
	if f.Modified.Nanosecond() == 0 {
		t.Errorf("expected a fraction of a second, got: %v", f.Modified)
	}
	if r, err = open(readTestdata(t, "rar250-recovery.rar"), nil); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if r.RecoveryOffset == 0 {
		t.Error("expected the start of a recovery record, got: 0")
	}
}

func TestReadErrors(t *testing.T) {
	t.Parallel()
	volumes := []string{"rar5-volumes.part1.rar", "rar5-volumes.part2.rar", "rar5-volumes.part3.rar"}
	for _, test := range []struct {
		name     string
		files    []string
		password string
		change   func(b [][]byte) [][]byte
		err      error
	}{
		{name: "empty", files: volumes[:1], change: func([][]byte) [][]byte { return [][]byte{{}} }, err: ErrFormat},
		{name: "not an archive", files: volumes[:1], change: func([][]byte) [][]byte { return [][]byte{bytes.Repeat([]byte("no "), 999)} }, err: ErrFormat},
		{name: "headers without a password", files: []string{"rar420-headers.rar"}, err: ErrPassword},
		{name: "headers with a wrong password", files: []string{"rar420-headers.rar"}, password: "no", err: ErrWrongPassword},
		{name: "headers of RAR 5 without a password", files: []string{"rar5-header-encrypted-comment.rar"}, err: ErrPassword},
		{name: "headers of RAR 5 with a wrong password", files: []string{"rar5-header-encrypted-comment.rar"}, password: "no", err: ErrWrongPassword},
		{name: "data without a password", files: []string{"rar14-password.rar"}, err: ErrPassword},
		{name: "a missing volume", files: volumes[:2], password: "password", err: ErrVolume},
		{name: "a wrong order", files: []string{volumes[0], volumes[2]}, password: "password", err: ErrVolume},
		{name: "damaged data", files: []string{"rar300-ppmd.rar"}, change: func(b [][]byte) [][]byte { b[0][len(b[0])/2] ^= 0xff; return b }, err: ErrChecksum},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			b := readTestdata(t, test.files...)
			if test.change != nil {
				b = test.change(b)
			}
			r, err := open(b, &ReaderOptions{Password: test.password})
			if err == nil {
				_, err = list(r)
			}
			if errors.Is(test.err, ErrChecksum) && errors.Is(err, ErrCorrupt) {
				return // Damage can show in the decoder or in the checksum.
			}
			if !errors.Is(err, test.err) {
				t.Fatalf("expected %v, got: %v", test.err, err)
			}
			if !strings.HasPrefix(test.err.Error(), "rar: ") {
				t.Errorf("expected an error that starts with rar, got: %v", test.err)
			}
		})
	}
}

// TestReadAnyOrder reads the files of a solid archive backwards, and two at the
// same time.
func TestReadAnyOrder(t *testing.T) {
	t.Parallel()
	files := sampleFiles()
	for _, format := range []Format{RAR13, RAR15, RAR20, RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			r, err := open(archive(t, &WriterOptions{Format: format, Solid: true}, files), nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			for i := len(files) - 1; i >= 0; i-- {
				if files[i].dir {
					continue
				}
				a, err := r.Files[i].Open()
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				half := make([]byte, len(files[i].data)/2)
				if _, err := io.ReadFull(a, half); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				whole, err := readFile(r.Files[i])
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				rest, err := io.ReadAll(a)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if !bytes.Equal(whole, files[i].data) || !bytes.Equal(append(half, rest...), files[i].data) {
					t.Errorf("%s: expected its data, got other bytes", files[i].name)
				}
				if err := a.Close(); err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
			}
		})
	}
}

// TestReadCut cuts an archive with a recovery record at every length. If it ends
// inside the record, every file is there, and RecoveryOffset tells where the
// record starts.
func TestReadCut(t *testing.T) {
	t.Parallel()
	files := []sample{{name: "a", data: []byte("hello, hello, hello")}, {name: "b", data: noise(700)}}
	for _, format := range []Format{RAR20, RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			b := archive(t, &WriterOptions{Format: format, Recovery: 10}, files)[0]
			r, err := open([][]byte{b}, nil)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			at := r.RecoveryOffset
			if at == 0 || r.Truncated {
				t.Fatalf("expected a whole archive with a recovery record, got: offset %d, truncated %v", at, r.Truncated)
			}
			for n := range len(b) {
				r, err := open([][]byte{b[:n]}, nil)
				if int64(n) < at+34 {
					continue // The name in the header tells what it is.
				}
				if err != nil {
					t.Fatalf("%d bytes: expected no error, got: %v", n, err)
				}
				if len(r.Files) != len(files) || r.RecoveryOffset != at {
					t.Fatalf("%d bytes: expected %d files and offset %d, got: %d and %d", n, len(files), at, len(r.Files), r.RecoveryOffset)
				}
			}
		})
	}
}

func TestReadBefore(t *testing.T) {
	t.Parallel()
	// An archive can come after a program that extracts it.
	for _, format := range []Format{RAR15, RAR50} {
		b := archive(t, &WriterOptions{Format: format}, []sample{{name: "a", data: []byte("data")}})[0]
		program := append([]byte("MZ"), noise(5000)...)
		r, err := open([][]byte{append(program, b...)}, nil)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if r.SFXSize != int64(len(program)) {
			t.Errorf("expected %d bytes before the archive, got: %d", len(program), r.SFXSize)
		}
		if got, err := readFile(r.Files[0]); err != nil || string(got) != "data" {
			t.Errorf("expected %q, got: %q, %v", "data", got, err)
		}
	}
}

func TestReadMaxDictionary(t *testing.T) {
	t.Parallel()
	b := archive(t, &WriterOptions{Dictionary: 1 << 20}, []sample{{name: "a", data: bytes.Repeat([]byte("data"), 99)}})
	for _, test := range []struct {
		most int64
		err  error
	}{{0, nil}, {1 << 20, nil}, {1 << 19, ErrUnsupported}} {
		r, err := open(b, &ReaderOptions{MaxDictionary: test.most})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := readFile(r.Files[0]); !errors.Is(err, test.err) {
			t.Errorf("limit %d: expected %v, got: %v", test.most, test.err, err)
		}
	}
}

// FuzzReader reads any bytes as an archive.
func FuzzReader(f *testing.F) {
	for _, name := range []string{"rar14-comment.rar", "rar250-recovery.rar", "rar300-ppmd.rar", "rar300-rarvm-rgb-gradient.rar", "rar5-filter-e8e9.rar", "rar723-comment.rar"} {
		f.Add(readTestdata(f, name)[0], uint8(0))
	}
	for _, format := range []Format{RAR13, RAR15, RAR20, RAR29, RAR50} {
		b := archive(f, &WriterOptions{Format: format, Solid: true}, sampleFiles()[:4])[0]
		f.Add(b, uint8(len(b)/2))
	}
	for _, format := range []Format{RAR20, RAR29, RAR50} {
		f.Add(bytes.Join(metaArchive(f, &WriterOptions{Format: format, Level: 1}), nil), uint8(0))
	}
	f.Fuzz(func(_ *testing.T, b []byte, cut uint8) {
		volumes := [][]byte{b}
		if n := int(cut); n > 0 && n < len(b) {
			volumes = [][]byte{b[:n], b[n:]}
		}
		r, err := open(volumes, &ReaderOptions{MaxDictionary: 1 << 22, Password: "x"})
		if err != nil {
			return
		}
		_, _ = r.ReadComment()
		start := time.Now()
		for _, file := range r.Files[:min(len(r.Files), 20)] {
			_, _ = file.ReadComment()
			_, _ = file.ReadACL()
			opens := []func() (io.ReadCloser, error){file.Open}
			for _, s := range file.Streams[:min(len(file.Streams), 3)] {
				opens = append(opens, s.Open)
			}
			for _, open := range opens {
				in, err := open()
				if err != nil {
					continue
				}
				_, _ = io.CopyN(io.Discard, in, 1<<20)
				_ = in.Close()
			}
			if time.Since(start) > 5*time.Second {
				panic("reading takes too long")
			}
		}
	})
}
