package rar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/xo/magic/compress/rar/internal/recovery"
)

// repairBytes repairs an archive in memory.
func repairBytes(b []byte, o *RepairOptions) ([]byte, *RepairReport, error) {
	var out bytes.Buffer
	report, err := Repair(&out, bytes.NewReader(b), int64(len(b)), o)
	return out.Bytes(), report, err
}

// goodFiles gives the names of the samples that an archive holds undamaged.
func goodFiles(b []byte, password string, files []sample) (good []string, err error) {
	r, err := open([][]byte{b}, &ReaderOptions{Password: password})
	if err != nil {
		return nil, err
	}
	for _, f := range r.Files {
		data, err := readFile(f)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(files, func(s sample) bool { return s.name == f.Name && bytes.Equal(s.data, data) }) {
			good = append(good, f.Name)
		}
	}
	return good, nil
}

// repairSamples are the files of the tests of a repair. Their data does not hold
// an archive.
func repairSamples() []sample {
	b := noise(25000)
	return []sample{
		{name: "first", data: b[:9000]},
		{name: "second.txt", data: words(20000)},
		{name: "third", data: b[9000:18000]},
		{name: "fourth", data: b[18000:]},
	}
}

// repairCases are the options that a record can come with.
var repairCases = []struct {
	name    string
	options WriterOptions
}{
	{"RAR20", WriterOptions{Format: RAR20, Level: 3, Recovery: 5}},
	{"RAR29", WriterOptions{Format: RAR29, Level: 3, Recovery: 5}},
	{"RAR29 encrypted", WriterOptions{Format: RAR29, Level: 1, Recovery: 5, Password: "x"}},
	{"RAR29 headers", WriterOptions{Format: RAR29, Level: 1, Recovery: 5, Password: "x", EncryptHeaders: true}},
	{"RAR50", WriterOptions{Format: RAR50, Level: 3, Recovery: 15}},
	{"RAR50 large", WriterOptions{Format: RAR50, Level: 3, Recovery: 120}},
	{"RAR50 encrypted", WriterOptions{Format: RAR50, Level: 1, Recovery: 15, Password: "x"}},
	{"RAR50 headers", WriterOptions{Format: RAR50, Level: 1, Recovery: 15, Password: "x", EncryptHeaders: true}},
	{"RAR20 program", WriterOptions{Format: RAR20, Level: 3, Recovery: 5, SFX: code(3000)}},
	{"RAR29 program", WriterOptions{Format: RAR29, Level: 3, Recovery: 5, SFX: code(3000)}},
	{
		"RAR29 program headers",
		WriterOptions{Format: RAR29, Level: 1, Recovery: 5, Password: "x", EncryptHeaders: true, SFX: code(3000)},
	},
	{"RAR50 program", WriterOptions{Format: RAR50, Level: 3, Recovery: 15, SFX: code(3000)}},
	{
		"RAR50 program headers",
		WriterOptions{Format: RAR50, Level: 1, Recovery: 15, Password: "x", EncryptHeaders: true, SFX: code(3000)},
	},
}

// TestRepairRecord damages archives in each part, and expects the original bytes.
func TestRepairRecord(t *testing.T) {
	t.Parallel()
	files := repairSamples()
	for _, test := range repairCases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			whole := archive(t, &test.options, files)[0]
			r, err := open([][]byte{whole}, &ReaderOptions{Password: test.options.Password})
			if err != nil || r.RecoveryOffset == 0 {
				t.Fatalf("expected a recovery record, got: none, %v", err)
			}
			record := int(r.RecoveryOffset)
			program := len(test.options.SFX)
			// Encrypted headers hide the name.
			name := max(bytes.Index(whole, []byte("second.txt")), 9000)
			change := func(at, n int) func([]byte) []byte {
				return func(b []byte) []byte {
					for i := at; i < at+n; i++ {
						b[i] ^= 0x55
					}
					return b
				}
			}
			for _, damage := range []struct {
				name  string
				apply func([]byte) []byte
			}{
				{"none", func(b []byte) []byte { return b }},
				{"start", change(1, 3)},
				{"signature", change(program+1, 3)},
				{"first header", change(program+10, 4)},
				{"data", change(program+4000, 300)},
				{"file header", change(name, 5)},
				{"before the record", change(record-40, 30)},
				{"deleted", func(b []byte) []byte { return slices.Delete(b, 12000, 12100) }},
				{"inserted", func(b []byte) []byte { return slices.Insert(b, 12000, noise(77)...) }},
			} {
				b := damage.apply(bytes.Clone(whole))
				out, report, err := repairBytes(b, &RepairOptions{Password: test.options.Password})
				if err != nil {
					t.Errorf("%s: expected no error, got: %v", damage.name, err)
					continue
				}
				if !bytes.Equal(out, whole) {
					t.Errorf("%s: expected the original archive, got another one: %+v", damage.name, report)
				}
				if !report.Verified || report.Rebuilt || report.Changed == bytes.Equal(b, whole) || report.Damaged != report.Repaired {
					t.Errorf("%s: expected a full repair, got: %+v", damage.name, report)
				}
			}
		})
	}
}

// TestRepairFalseRecord takes bytes away, so that the headers seem to go on in the
// data of a file. That data looks like the header of a recovery record that the
// end of the archive cuts off.
func TestRepairFalseRecord(t *testing.T) {
	t.Parallel()
	false15 := append([]byte{0, 0, head15Protect, 0, 0x80, 0xff, 0xff}, noise(9000)...)
	for _, format := range []Format{RAR20, RAR29} {
		o := &WriterOptions{Format: format, Store: true, Recovery: 5}
		whole := archive(t, o, []sample{{name: "a.bin", data: noise(9000)}, {name: "b.bin", data: false15}})[0]
		r := openArchive(t, [][]byte{whole}, "")
		first, second := r.Files[0].parts[0], r.Files[1].parts[0]
		moved := int(second.off - first.off - first.size)
		b := slices.Delete(bytes.Clone(whole), 5000, 5000+moved)
		v, err := (&repairer{}).parser15(bytes.NewReader(b), int64(len(b)), 0).parse()
		if err != nil || v.recovery == 0 || v.recovery == r.RecoveryOffset-int64(moved) {
			t.Fatalf("%s: expected a false record, got: %+v, %v", formatName(format), v, err)
		}
		out, report, err := repairBytes(b, nil)
		if err != nil || !report.Verified || report.RecordError != nil || !bytes.Equal(out, whole) {
			t.Errorf("%s: expected the original archive, got: %+v and %v", formatName(format), report, err)
		}
	}
}

// TestRepairMovedAndDamaged takes bytes away in one sector of RAR 2.0 to 4.x, and
// damages another sector that has the same parity sector.
func TestRepairMovedAndDamaged(t *testing.T) {
	t.Parallel()
	for _, o := range []WriterOptions{
		{Format: RAR20, Level: 3, Recovery: 5},
		{Format: RAR29, Level: 3, Recovery: 5},
		{Format: RAR29, Level: 3, Recovery: 5, Password: "x", EncryptHeaders: true},
	} {
		whole := archive(t, &o, repairSamples())[0]
		record := openArchive(t, [][]byte{whole}, o.Password).RecoveryOffset
		parity := int(recovery.ParitySectors(record, o.Recovery))
		last := int(record) / recovery.Sector
		for _, moved := range []int{parity + 1, last / 2, last - 1} {
			b := bytes.Clone(whole)
			at := (moved-parity)*recovery.Sector + 400
			for i := range 5 {
				b[at+i] ^= 0x55
			}
			b = slices.Delete(b, moved*recovery.Sector+100, moved*recovery.Sector+170)
			out, report, err := repairBytes(b, &RepairOptions{Password: o.Password})
			if err != nil || !report.Verified || !bytes.Equal(out, whole) {
				t.Errorf("%s %t, sector %d: expected the original archive, got: %+v and %v", formatName(o.Format), o.EncryptHeaders, moved, report, err)
			}
		}
	}
}

// TestRepairOwnRecord damages the record itself. The files must stay good.
func TestRepairOwnRecord(t *testing.T) {
	t.Parallel()
	files := repairSamples()
	for _, test := range repairCases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			whole := archive(t, &test.options, files)[0]
			r, err := open([][]byte{whole}, &ReaderOptions{Password: test.options.Password})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			record := int(r.RecoveryOffset)
			for _, name := range []string{"header", "middle", "cut", "gone"} {
				b := bytes.Clone(whole)
				switch name {
				case "header":
					b[record+9] ^= 1
				case "middle":
					b[(record+len(b))/2] ^= 1
				case "cut":
					b = b[:(record+len(b))/2]
				case "gone":
					b = b[:record]
				}
				out, report, err := repairBytes(b, &RepairOptions{Password: test.options.Password})
				if err != nil {
					t.Errorf("%s: expected no error, got: %v", name, err)
					continue
				}
				good, err := goodFiles(out, test.options.Password, files)
				if err != nil || len(good) != len(files) {
					t.Errorf("%s: expected all files, got: %v, %v and %+v", name, good, err, report)
				}
			}
		})
	}
}

// TestRepairTooMuch damages more than a record can repair. The files outside of
// the damage must stay good, and the report must not call the archive good.
func TestRepairTooMuch(t *testing.T) {
	t.Parallel()
	files := repairSamples()
	for _, test := range repairCases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			o := test.options
			o.Recovery = 1
			b := archive(t, &o, files)[0]
			for i := len(o.SFX) + 1000; i < len(o.SFX)+8500; i++ {
				b[i] ^= byte(i*7) | 1
			}
			out, report, err := repairBytes(b, &RepairOptions{Password: test.options.Password})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if report.Verified || report.RecordError == nil {
				t.Errorf("expected a report of the damage, got: %+v", report)
			}
			good, err := goodFiles(out, test.options.Password, files)
			if want := []string{"second.txt", "third", "fourth"}; err != nil || !slices.Equal(good, want) {
				t.Errorf("expected %q, got: %q and %v", want, good, err)
			}
		})
	}
}

// TestRebuild repairs archives that have no record. The file with the damaged
// header is lost, and the others are not.
func TestRebuild(t *testing.T) {
	t.Parallel()
	files := repairSamples()
	for _, test := range []struct {
		name    string
		options WriterOptions
	}{
		{"RAR15", WriterOptions{Format: RAR15, Level: 3}},
		{"RAR20", WriterOptions{Format: RAR20, Level: 3}},
		{"RAR29", WriterOptions{Format: RAR29, Level: 3}},
		{"RAR29 encrypted", WriterOptions{Format: RAR29, Level: 3, Password: "x"}},
		{"RAR50", WriterOptions{Format: RAR50, Level: 3}},
		{"RAR50 stored", WriterOptions{Format: RAR50, Store: true}},
		{"RAR50 quick open", WriterOptions{Format: RAR50, Level: 1, QuickOpen: true}},
		{"RAR29 headers", WriterOptions{Format: RAR29, Level: 3, Password: "x", EncryptHeaders: true}},
		{"RAR29 program headers", WriterOptions{Format: RAR29, Level: 3, Password: "x", EncryptHeaders: true, SFX: code(3000)}},
		{"RAR50 encrypted", WriterOptions{Format: RAR50, Level: 1, Password: "x"}},
		{"RAR20 program", WriterOptions{Format: RAR20, Level: 3, SFX: code(3000)}},
		{"RAR29 program", WriterOptions{Format: RAR29, Level: 3, SFX: code(3000)}},
		{"RAR50 program", WriterOptions{Format: RAR50, Level: 3, SFX: code(3000)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			whole := archive(t, &test.options, files)[0]
			at := bytes.Index(whole, []byte("second.txt"))
			if test.options.EncryptHeaders {
				f := openArchive(t, [][]byte{whole}, test.options.Password).Files[1]
				at = len(test.options.SFX) + int(f.coder.(*coder15).first.start) + 30
			}
			for _, damage := range []struct {
				name  string
				apply func([]byte) []byte
				want  []string
			}{
				{"header", func(b []byte) []byte { b[at] ^= 1; return b }, []string{"first", "third", "fourth"}},
				{"main header", func(b []byte) []byte { b[len(test.options.SFX)+9] ^= 1; b[at] ^= 1; return b }, []string{"first", "third", "fourth"}},
				{"cut", func(b []byte) []byte { return b[:len(b)-1000] }, []string{"first", "second.txt", "third"}},
				{"deleted", func(b []byte) []byte { return slices.Delete(b, at-3, at+100) }, []string{"first", "third", "fourth"}},
			} {
				out, report, err := repairBytes(damage.apply(bytes.Clone(whole)), &RepairOptions{Password: test.options.Password})
				if err != nil {
					t.Errorf("%s: expected no error, got: %v", damage.name, err)
					continue
				}
				if !report.Rebuilt || !report.Changed || report.Verified || report.RecordError != nil {
					t.Errorf("%s: expected a rebuilt archive, got: %+v", damage.name, report)
				}
				good, err := goodFiles(out, test.options.Password, files)
				if err != nil || !slices.Equal(good, damage.want) {
					t.Errorf("%s: expected %q, got: %q and %v", damage.name, damage.want, good, err)
				}
				again, _, err := repairBytes(out, &RepairOptions{Password: test.options.Password})
				if err != nil || !bytes.Equal(again, out) {
					t.Errorf("%s: expected that a second repair changes nothing, got: another archive, %v", damage.name, err)
				}
			}
		})
	}
}

// TestRebuildServices holds that a file of RAR 5 keeps its streams and its access
// control list. The headers of RAR 2.9 for these do not move, as with rar.
func TestRebuildServices(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR29, RAR50} {
		b := metaArchive(t, &WriterOptions{Format: format, Level: 1})[0]
		b[bytes.Index(b, []byte("old.txt"))] ^= 1
		out, report, err := repairBytes(b, nil)
		if err != nil || !report.Rebuilt {
			t.Fatalf("%s: expected a rebuilt archive, got: %+v and %v", formatName(format), report, err)
		}
		r, err := open([][]byte{out}, nil)
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", formatName(format), err)
		}
		if len(r.Files) != 5 {
			t.Errorf("%s: expected 5 files, got: %d", formatName(format), len(r.Files))
		}
		first := r.Files[0]
		acl, err := first.ReadACL()
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", formatName(format), err)
		}
		if kept := format == RAR50; (len(first.Streams) == 3) != kept || (acl != nil) != kept {
			t.Errorf("%s: expected that the services stay to be %t, got: %d streams and a list of %d bytes",
				formatName(format), kept, len(first.Streams), len(acl))
		}
	}
}

// TestRebuildLarge holds that a megabyte of random data, which has many bytes
// that look like the start of a header, is not too much for a scan.
func TestRebuildLarge(t *testing.T) {
	t.Parallel()
	data := noise(2 << 20)
	files := []sample{{name: "first", data: data[:1<<20]}, {name: "second", data: data[1<<20:]}, {name: "third", data: words(5000)}}
	for _, o := range []WriterOptions{
		{Format: RAR29, Store: true},
		{Format: RAR29, Store: true, Password: "x", EncryptHeaders: true},
		{Format: RAR50, Store: true},
		{Format: RAR50, Store: true, Password: "x", EncryptHeaders: true},
	} {
		b := archive(t, &o, files)[0]
		b = slices.Delete(b, 5000, 5010)
		out, report, err := repairBytes(b, &RepairOptions{Password: o.Password})
		if err != nil || !report.Rebuilt {
			t.Errorf("%s: expected a rebuilt archive, got: %+v and %v", formatName(o.Format), report, err)
			continue
		}
		good, err := goodFiles(out, o.Password, files)
		if want := []string{"second", "third"}; err != nil || !slices.Equal(good, want) {
			t.Errorf("%s: expected %q, got: %q and %v", formatName(o.Format), want, good, err)
		}
	}
}

// TestRepairHeaders rebuilds archives with encrypted headers, which needs the
// password.
func TestRepairHeaders(t *testing.T) {
	t.Parallel()
	files := repairSamples()
	for _, format := range []Format{RAR29, RAR50} {
		t.Run(formatName(format), func(t *testing.T) {
			t.Parallel()
			b := archive(t, &WriterOptions{Format: format, Password: "x", EncryptHeaders: true}, files)[0]
			b = b[:len(b)-1000]
			out, report, err := repairBytes(b, &RepairOptions{Password: "x"})
			if err != nil || !report.Rebuilt {
				t.Fatalf("expected a rebuilt archive, got: %+v and %v", report, err)
			}
			good, err := goodFiles(out, "x", files)
			if want := []string{"first", "second.txt", "third"}; err != nil || !slices.Equal(good, want) {
				t.Errorf("expected %q, got: %q and %v", want, good, err)
			}
			if out, _, err := repairBytes(b, nil); !errors.Is(err, ErrPassword) || len(out) != 0 {
				t.Errorf("expected %v and no output, got: %d bytes and %v", ErrPassword, len(out), err)
			}
			if out, _, err := repairBytes(b, &RepairOptions{Password: "y"}); !errors.Is(err, ErrWrongPassword) || len(out) != 0 {
				t.Errorf("expected %v and no output, got: %d bytes and %v", ErrWrongPassword, len(out), err)
			}
		})
	}
}

// TestRepairSalts damages the salts before the encrypted headers of RAR 2.9 to
// 4.x. Another header with the same salt tells what they were.
func TestRepairSalts(t *testing.T) {
	t.Parallel()
	files := repairSamples()
	whole := archive(t, &WriterOptions{Format: RAR29, Level: 1, Password: "x", EncryptHeaders: true}, files)[0]
	second := int(openArchive(t, [][]byte{whole}, "x").Files[1].coder.(*coder15).first.start)
	single := archive(t, &WriterOptions{Format: RAR29, Level: 1, Password: "x", EncryptHeaders: true}, files[:1])[0]
	zeros := slices.Insert(bytes.Clone(whole), second, make([]byte, 1<<20)...)
	for _, test := range []struct {
		name string
		data []byte
		at   []int // The bytes to damage.
		want int
	}{
		{"first", whole, []int{21}, 4},
		{"second", whole, []int{second}, 4},
		{"main header and second", whole, []int{12, second + 7}, 4},
		{"zeros", zeros, nil, 4},
		{"the only file", single, []int{21}, 1},
		{"both ends", whole, []int{21, len(whole) - 20}, 0},
	} {
		b := bytes.Clone(test.data)
		for _, at := range test.at {
			b[at] ^= 0x40
		}
		out, report, err := repairBytes(b, &RepairOptions{Password: "x"})
		if test.want == 0 {
			// Without a salt, this looks like a wrong password.
			if !errors.Is(err, ErrWrongPassword) {
				t.Errorf("%s: expected %v, got: %v", test.name, ErrWrongPassword, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", test.name, err)
			continue
		}
		good, err := goodFiles(out, "x", files)
		if err != nil || len(good) != test.want || !report.Rebuilt || report.Format != RAR29 {
			t.Errorf("%s: expected %d files, got: %q, %v and %+v", test.name, test.want, good, err, report)
		}
	}
}

// TestRepairNested holds that the files of an archive inside another one do not
// move to the outer one.
func TestRepairNested(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR29, RAR50} {
		inner := archive(t, &WriterOptions{Format: format, Store: true}, repairSamples())[0]
		files := []sample{{name: "a", data: words(500)}, {name: "in.rar", data: inner}, {name: "b", data: words(700)}}
		b := archive(t, &WriterOptions{Format: format, Store: true}, files)[0]
		b = b[:len(b)-300]
		out, _, err := repairBytes(b, nil)
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", formatName(format), err)
			continue
		}
		good, err := goodFiles(out, "", files)
		if want := []string{"a", "in.rar"}; err != nil || !slices.Equal(good, want) {
			t.Errorf("%s: expected %q, got: %q and %v", formatName(format), want, good, err)
		}
	}
}

func TestRepairErrors(t *testing.T) {
	t.Parallel()
	old := archive(t, &WriterOptions{Format: RAR13}, repairSamples())[0]
	for _, test := range []struct {
		name string
		data []byte
		want error
	}{
		{"nothing", nil, ErrRepair},
		{"no archive", noise(5000), ErrRepair},
		{"only a signature", []byte(sig50), ErrRepair},
		{"RAR 1.3", old, ErrUnsupported},
	} {
		if out, _, err := repairBytes(test.data, nil); !errors.Is(err, test.want) || len(out) != 0 {
			t.Errorf("%s: expected %v and no output, got: %d bytes and %v", test.name, test.want, len(out), err)
		}
	}
}

// brokenReader gives an error after some bytes.
type brokenReader struct {
	r    io.ReaderAt
	from int64
	err  error
}

func (r brokenReader) ReadAt(b []byte, off int64) (int, error) {
	if off+int64(len(b)) > r.from {
		return 0, r.err
	}
	return r.r.ReadAt(b, off) //nolint:wrapcheck // the test gives the error as it is
}

// TestRepairReadError holds that an error of the reader is not taken for damage.
func TestRepairReadError(t *testing.T) {
	t.Parallel()
	fail := errors.New("no more data")
	for _, format := range []Format{RAR20, RAR29, RAR50} {
		b := archive(t, &WriterOptions{Format: format, Recovery: 5}, repairSamples())[0]
		b[3000] ^= 1
		for from := 0; from < len(b); from += 1777 {
			var out bytes.Buffer
			_, err := Repair(&out, brokenReader{bytes.NewReader(b), int64(from), fail}, int64(len(b)), nil)
			if !errors.Is(err, fail) || out.Len() != 0 {
				t.Errorf("%s: %d: expected %v and no output, got: %d bytes and %v", formatName(format), from, fail, out.Len(), err)
			}
		}
	}
}

// TestRepairTempFiles holds that a repair without memory gives the same bytes,
// and closes its files.
func TestRepairTempFiles(t *testing.T) {
	t.Parallel()
	for _, format := range []Format{RAR20, RAR29, RAR50} {
		whole := archive(t, &WriterOptions{Format: format, Recovery: 5}, repairSamples())[0]
		b := bytes.Clone(whole)
		b[3000] ^= 1
		dir := t.TempDir()
		var closed []*int
		out, _, err := repairBytes(b, &RepairOptions{MaxMemory: -1, TempFile: func() (TempFile, error) {
			f, err := os.CreateTemp(dir, "")
			closed = append(closed, new(int))
			return countedFile{f, closed[len(closed)-1]}, err //nolint:wrapcheck // the test gives the error as it is
		}})
		if err != nil || !bytes.Equal(out, whole) {
			t.Errorf("%s: expected the original archive, got: another one, %v", formatName(format), err)
		}
		if len(closed) != 1 || *closed[0] != 1 {
			t.Errorf("%s: expected one file that is closed once, got: %d files", formatName(format), len(closed))
		}
		own := t.TempDir()
		out, _, err = repairBytes(b, &RepairOptions{MaxMemory: -1, TempDir: own})
		if left, e := os.ReadDir(own); err != nil || !bytes.Equal(out, whole) || e != nil || len(left) != 0 {
			t.Errorf("%s: expected the original archive and no files, got: %d files, %v, %v", formatName(format), len(left), err, e)
		}
		fail := errors.New("no more files")
		_, _, err = repairBytes(b, &RepairOptions{MaxMemory: -1, TempFile: func() (TempFile, error) { return nil, fail }})
		if !errors.Is(err, fail) {
			t.Errorf("%s: expected %v, got: %v", formatName(format), fail, err)
		}
	}
}

// TestRepairTestdata damages archives of rar and rars.
func TestRepairTestdata(t *testing.T) {
	t.Parallel()
	b := readTestdata(t, "rar250-recovery.rar")[0]
	for at := 0; at < len(b); at += max(len(b)/40, 1) {
		c := bytes.Clone(b)
		c[at] ^= 0x10
		out, report, err := repairBytes(c, nil)
		if err != nil {
			t.Errorf("%d: expected no error, got: %v", at, err)
			continue
		}
		if report.Verified && !bytes.Equal(out[:at], b[:at]) {
			t.Errorf("%d: expected the original bytes, got others: %+v", at, report)
		}
	}
}

// TestRARLABRepair lets rar repair archives of the Writer, and Repair the
// archives of rar. It skips without rar.
func TestRARLABRepair(t *testing.T) {
	t.Parallel()
	needRAR(t)
	files := repairSamples()
	t.Run("rar repairs", func(t *testing.T) {
		t.Parallel()
		for i, test := range repairCases {
			dir := t.TempDir()
			whole := archive(t, &test.options, files)[0]
			b := bytes.Clone(whole)
			for i := range 300 {
				b[4000+i] ^= 0x55
			}
			writeFile(t, dir, "a.rar", b)
			args := []string{"r", "-y", "a.rar"}
			if p := test.options.Password; p != "" {
				args = append(args, "-p"+p)
			}
			// The exit code is 3 after a good repair of RAR 2.0. The file tells more.
			cmd := exec.Command("rar", args...) //nolint:gosec // the test gives the arguments
			cmd.Dir = dir
			_ = cmd.Run()
			// rar writes its own end header after a record of RAR 5.
			end := 0
			if test.options.Format == RAR50 {
				end = 32
			}
			fixed := loadFile(t, dir, "fixed.a.rar")
			if len(fixed) != len(whole) || !bytes.Equal(fixed[:len(whole)-end], whole[:len(whole)-end]) {
				t.Errorf("%d %s: expected the original archive from rar, got another one", i, test.name)
			}
		}
	})
	t.Run("rar reads", func(t *testing.T) {
		t.Parallel()
		// rar makes no new archive if the headers are encrypted, but it reads one.
		b := archive(t, &WriterOptions{Format: RAR29, Level: 1, Password: "x", EncryptHeaders: true}, files)[0]
		out, report, err := repairBytes(b[:len(b)-1000], &RepairOptions{Password: "x"})
		if err != nil || !report.Rebuilt {
			t.Fatalf("expected a rebuilt archive, got: %+v and %v", report, err)
		}
		checkRAR(t, t.TempDir(), "a.rar", out, "x")
	})
	for _, flags := range [][]string{{"-rr15"}, {"-rr120"}, {"-rr15", "-hpx"}, {"-rr15", "-s", "-qo+"}, {"-rr15", "-m0"}} {
		t.Run(fmt.Sprint(flags), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			args := append([]string{"a"}, flags...)
			args = append(args, "a.rar")
			for _, f := range files {
				writeFile(t, dir, f.name, f.data)
				args = append(args, f.name)
			}
			runRAR(t, dir, args...)
			whole := loadFile(t, dir, "a.rar")
			for _, damage := range []func([]byte) []byte{
				func(b []byte) []byte { b[60] ^= 1; b[9000] ^= 1; return b },
				func(b []byte) []byte { return slices.Delete(b, 5000, 5050) },
				func(b []byte) []byte { return slices.Insert(b, 5000, noise(60)...) },
			} {
				out, report, err := repairBytes(damage(bytes.Clone(whole)), &RepairOptions{Password: "x"})
				if err != nil || !report.Verified || !bytes.Equal(out, whole) {
					t.Errorf("expected the original archive, got: %+v and %v", report, err)
				}
			}
		})
	}
}

// FuzzRepair changes archives in two places. The repair must not panic, and an
// archive that it calls verified must be the original.
func FuzzRepair(f *testing.F) {
	files := repairSamples()
	seeds := make([][]byte, 0, len(repairCases))
	for i, test := range repairCases {
		seeds = append(seeds, archive(f, &test.options, files)[0])
		f.Add(uint8(i), uint32(4000), uint16(100), uint32(9000), uint16(3), uint8(i), []byte{})
	}
	f.Add(uint8(100), uint32(0), uint16(0), uint32(0), uint16(0), uint8(0), []byte(sig50+"xxxxxxxxxxxx"))
	f.Add(uint8(100), uint32(0), uint16(0), uint32(0), uint16(0), uint8(0), readTestdata(f, "rar250-recovery.rar")[0])
	f.Fuzz(func(t *testing.T, which uint8, at uint32, n uint16, at2 uint32, n2 uint16, how uint8, raw []byte) {
		if int(which) >= len(seeds) {
			// Any bytes.
			var out bytes.Buffer
			if _, err := Repair(&out, bytes.NewReader(raw), int64(len(raw)), nil); err != nil && out.Len() != 0 {
				t.Errorf("expected no output with %v, got: %d bytes", err, out.Len())
			}
			return
		}
		whole := seeds[which]
		b := bytes.Clone(whole)
		for i, d := range [][2]int{{int(at), int(n)}, {int(at2), int(n2)}} {
			from := d[0] % len(b)
			to := min(from+d[1]%4000, len(b)-1)
			switch how >> (2 * i) & 3 {
			case 0:
				b = slices.Delete(b, from, to)
			case 1:
				b = slices.Insert(b, from, noise(to-from)...)
			default:
				for i := from; i < to; i++ {
					b[i] ^= 0x33
				}
			}
			if len(b) < 2 {
				return
			}
		}
		password := repairCases[which].options.Password
		out, report, err := repairBytes(b, &RepairOptions{Password: password})
		if err != nil {
			return
		}
		if report.Verified {
			good, err := goodFiles(out, password, files)
			if err != nil || len(good) != len(files) {
				t.Errorf("expected all files in a verified archive, got: %q and %v, %+v", good, err, report)
			}
		}
	})
}
