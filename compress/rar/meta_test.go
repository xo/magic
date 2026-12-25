package rar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// metaFile is a file with metadata, for the tests.
type metaFile struct {
	header  FileHeader
	data    []byte
	streams map[string][]byte
	order   []string // The names of the streams in their order.
}

// metaTime is a time that RAR 2.9 can hold too, in steps of 100 ns.
var metaTime = time.Date(2024, 6, 15, 12, 34, 57, 123456700, time.Local)

// metaFiles gives files with all the metadata that a format can hold.
func metaFiles(f Format, volumes bool) []metaFile {
	files := []metaFile{
		{header: FileHeader{Name: "words.txt"}, data: words(20000)},
		{header: FileHeader{Name: "dir", Dir: true}},
		{header: FileHeader{Name: "dir/ñandú 新建文本.txt"}, data: words(9000)},
		{header: FileHeader{Name: "empty"}},
		{header: FileHeader{Name: "old.txt;3", Version: 3}, data: words(500)},
		{header: FileHeader{Name: "last"}, data: code(12000)},
	}
	for i := range files {
		h := &files[i].header
		h.HostOS, h.Attributes, h.Modified = HostUnix, 0o644, sampleTime
		if h.Dir {
			h.Attributes = 0o755
		}
		if f == RAR13 {
			h.Name = strings.Map(func(r rune) rune { return r & 0x7f }, h.Name)
			h.Version = 0
		}
		if f >= RAR29 || f == RAR20 && !volumes {
			h.Owner = &Owner{User: fmt.Sprintf("user%d", i), Group: "ñ"}
		}
		if f >= RAR29 {
			h.Modified = metaTime
			h.Created, h.Accessed = metaTime.Add(-time.Hour), metaTime.Add(time.Duration(i)*time.Second).Truncate(time.Second)
			h.ACL = append([]byte{1, 0, 4, 0x80}, noise(100*i)...)
			files[i].order = []string{":Zone.Identifier", ":größe:$DATA", ":empty"}[:3-i%2]
			files[i].streams = map[string][]byte{":Zone.Identifier": []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), ":größe:$DATA": words(15000 + i), ":empty": nil}
		}
	}
	if f >= RAR50 {
		files[0].header.Owner = &Owner{UID: 4242, HasUID: true, Group: "root"}
		files[3].header.Owner = &Owner{HasUID: true, GID: 1 << 40, HasGID: true}
	}
	return files
}

// metaArchive writes the files of metaFiles.
func metaArchive(t testing.TB, o *WriterOptions) [][]byte {
	t.Helper()
	w, m, err := newMemoryWriter(o)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, f := range metaFiles(o.Format, o.VolumeSize != 0) {
		out, err := w.CreateHeader(&f.header)
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", f.header.Name, err)
		}
		if _, err := out.Write(f.data); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for _, name := range f.order {
			out, err := w.CreateStream(strings.TrimPrefix(name, ":"))
			if err != nil {
				t.Fatalf("%s%s: expected no error, got: %v", f.header.Name, name, err)
			}
			if _, err := out.Write(f.streams[name]); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return m.bytes()
}

// readStream reads a stream to its end.
func readStream(s *Stream) ([]byte, error) {
	r, err := s.Open()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	return b, errors.Join(err, r.Close())
}

// TestMetadata writes owners, access control lists, streams, versions, names
// and times in every format, and reads them again.
func TestMetadata(t *testing.T) {
	t.Parallel()
	for format := RAR13; format <= RAR70; format++ {
		for _, test := range []struct {
			name    string
			options WriterOptions
			least   Format
		}{
			{name: "default"},
			{name: "stored", options: WriterOptions{Store: true}},
			{name: "solid", options: WriterOptions{Solid: true, Level: 3}},
			{name: "password", options: WriterOptions{Level: 1, Password: "sesame"}},
			{name: "headers", options: WriterOptions{Level: 1, Password: "sesame", EncryptHeaders: true}, least: RAR29},
			{name: "recovery", options: WriterOptions{Level: 1, Recovery: 5}, least: RAR20},
			{name: "quick open", options: WriterOptions{Level: 1, QuickOpen: true, BLAKE2sp: true}, least: RAR50},
			{name: "volumes", options: WriterOptions{Level: 1, VolumeSize: 3000}, least: RAR15},
			{name: "small volumes", options: WriterOptions{Store: true, VolumeSize: 900}, least: RAR29},
			{name: "solid volumes", options: WriterOptions{Level: 1, VolumeSize: 3000, Solid: true, Password: "sesame"}, least: RAR29},
			{name: "headers volumes", options: WriterOptions{Level: 1, VolumeSize: 3000, Password: "sesame", EncryptHeaders: true}, least: RAR29},
			{name: "recovery volumes", options: WriterOptions{Level: 1, VolumeSize: 5000, Recovery: 20}, least: RAR50},
			{name: "no memory", options: WriterOptions{Level: 1, MaxMemory: -1}},
		} {
			if format < test.least {
				continue
			}
			t.Run(formatName(format)+"/"+test.name, func(t *testing.T) {
				t.Parallel()
				sampled(t)
				o := test.options
				o.Format = format
				if o.MaxMemory != 0 {
					o.TempDir = t.TempDir()
				}
				checkMeta(t, metaArchive(t, &o), &o)
			})
		}
	}
}

func checkMeta(t *testing.T, volumes [][]byte, o *WriterOptions) {
	t.Helper()
	r, err := open(volumes, &ReaderOptions{Password: o.Password})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for i, b := range volumes {
		if o.VolumeSize != 0 && int64(len(b)) > o.VolumeSize {
			t.Errorf("volume %d: expected at most %d bytes, got: %d", i, o.VolumeSize, len(b))
		}
	}
	files := metaFiles(o.Format, o.VolumeSize != 0)
	if len(r.Files) != len(files) {
		t.Fatalf("expected %d files, got: %d", len(files), len(r.Files))
	}
	for i, f := range r.Files {
		want := files[i]
		h := want.header
		if f.Name != h.Name || f.Version != h.Version || !reflect.DeepEqual(f.Owner, h.Owner) {
			t.Errorf("expected %q, version %d, owner %+v, got: %q, %d, %+v", h.Name, h.Version, h.Owner, f.Name, f.Version, f.Owner)
		}
		if !f.Modified.Equal(h.Modified) || !f.Created.Equal(h.Created) || !f.Accessed.Equal(h.Accessed) {
			t.Errorf("%s: expected times %v, %v, %v, got: %v, %v, %v", f.Name, h.Modified, h.Created, h.Accessed, f.Modified, f.Created, f.Accessed)
		}
		if acl, err := f.ReadACL(); err != nil || !bytes.Equal(acl, h.ACL) {
			t.Errorf("%s: expected a list of %d bytes, got: %d, %v", f.Name, len(h.ACL), len(acl), err)
		}
		if len(f.Streams) != len(want.order) {
			t.Fatalf("%s: expected %d streams, got: %d", f.Name, len(want.order), len(f.Streams))
		}
		for j, s := range f.Streams {
			data := want.streams[want.order[j]]
			if s.Name != want.order[j] || s.Size != int64(len(data)) {
				t.Errorf("%s: expected stream %q of %d bytes, got: %q, %d", f.Name, want.order[j], len(data), s.Name, s.Size)
			}
			// The streams do not disturb a solid archive.
			if got, err := readStream(s); err != nil || !bytes.Equal(got, data) {
				t.Errorf("%s%s: expected %d bytes, got: %d, %v", f.Name, s.Name, len(data), len(got), err)
			}
		}
		if got, err := readFile(f); err != nil || !bytes.Equal(got, want.data) {
			t.Errorf("%s: expected %d bytes, got: %d, %v", f.Name, len(want.data), len(got), err)
		}
	}
}

// TestMetadataErrors checks what the formats cannot hold.
func TestMetadataErrors(t *testing.T) {
	t.Parallel()
	owner := &Owner{User: "root", Group: "root"}
	for _, test := range []struct {
		options WriterOptions
		header  FileHeader
	}{
		{WriterOptions{Format: RAR15}, FileHeader{Name: "a", Owner: owner}},
		{WriterOptions{Format: RAR20, VolumeSize: 9999}, FileHeader{Name: "a", Owner: owner}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: "a", Owner: &Owner{UID: 1, HasUID: true, Group: "root"}}},
		{WriterOptions{}, FileHeader{Name: "a", Owner: &Owner{User: "a\x00"}}},
		{WriterOptions{}, FileHeader{Name: "a", Owner: &Owner{User: strings.Repeat("a", 1<<15)}}},
		{WriterOptions{Format: RAR20}, FileHeader{Name: "a", ACL: []byte{1}}},
		{WriterOptions{}, FileHeader{Name: "a", ACL: make([]byte, maxACL+1)}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: "a", Accessed: time.Date(1979, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: "a", Comment: "c", Created: sampleTime}},
		{WriterOptions{Format: RAR29}, FileHeader{Name: strings.Repeat("ñ", 30000)}},
	} {
		w, _, err := newMemoryWriter(&test.options)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := w.CreateHeader(&test.header); !errors.Is(err, ErrOption) {
			t.Errorf("expected %v, got: %v", ErrOption, err)
		}
	}
	for _, test := range []struct {
		format Format
		file   bool
		name   string
	}{{RAR20, true, "a"}, {RAR29, true, ""}, {RAR50, true, ":"}, {RAR50, true, "a\x00"}, {RAR50, true, "\xff"}, {RAR50, false, "a"}} {
		w, _, err := newMemoryWriter(&WriterOptions{Format: test.format})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if test.file {
			if _, err := w.Create("a"); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		if _, err := w.CreateStream(test.name); !errors.Is(err, ErrOption) {
			t.Errorf("%+v: expected %v, got: %v", test, ErrOption, err)
		}
	}
}

// TestPackName checks packed names against those that RAR 3.93 for Unix, rar
// 7.30 and, for the one with an old name, WinRAR 4.20 wrote.
func TestPackName(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, old, packed string }{
		{"新建文本文档.txt", "", "ef\xb0\xfa^\x87,g`\x87ch.t\x00xt"},
		{"тест.txt", "", "\x04UB5AB\x00.txt"},
		{"aaaañbbbb.txt", "", "\x01\xc3\x02\xf1b\x01\x00.txt"},
		{"ｌa..ｌｌ", "", "\xff@La..\xc0\x80\x1e"},
		{"2中文.txt", "2??.txt", "N\x1b2-\x87e\x02"},
	} {
		if test.old == "" {
			if got := packName(test.name); got != test.packed {
				t.Errorf("expected %q, got: %q", test.packed, got)
			}
			test.old = test.name
		}
		if got, ok := unpackName(test.old, test.packed); !ok || got != test.name {
			t.Errorf("expected %q, got: %q", test.name, got)
		}
	}
}

// TestOwnerBytes checks the blocks of an owner against those that rar wrote:
// RAR 2 for the first one, and rar 7.30 for the others.
func TestOwnerBytes(t *testing.T) {
	t.Parallel()
	if want, got := "c31f77008012000800000001010004000400726f6f74726f6f74", hex.EncodeToString(ownerBlock20(&Owner{User: "root", Group: "root"})); got != want {
		t.Errorf("expected %q, got: %q", want, got)
	}
	for _, test := range []struct {
		record string
		owner  Owner
	}{
		{"0a06030361626303616263", Owner{User: "abc", Group: "abc"}},
		{"06060c9221f721", Owner{UID: 4242, GID: 4343, HasUID: true, HasGID: true}},
		{"09060604726f6f749221", Owner{Group: "root", UID: 4242, HasUID: true}},
		{"09060904726f6f74f721", Owner{User: "root", GID: 4343, HasGID: true}},
	} {
		b := appendOwner50(nil, &test.owner)
		if got := hex.EncodeToString(b); got != test.record {
			t.Errorf("expected %q, got: %q", test.record, got)
		}
		if got := parseOwner50(b[2:]); got == nil || *got != test.owner {
			t.Errorf("expected %+v, got: %+v", test.owner, got)
		}
		if got := parseOwner50(b[2 : len(b)-1]); got != nil {
			t.Errorf("expected no owner from a record that is cut, got: %+v", got)
		}
	}
}

// TestArchiveName reads the name and the time of an archive again.
func TestArchiveName(t *testing.T) {
	t.Parallel()
	b := archive(t, &WriterOptions{Name: "first.rar", Created: metaTime}, sampleFiles()[1:3])
	r, err := open(b, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if r.Name != "first.rar" || !r.Created.Equal(metaTime) || r.VolumeNumber != 0 {
		t.Errorf("expected %q of %v, got: %q of %v, volume %d", "first.rar", metaTime, r.Name, r.Created, r.VolumeNumber)
	}
	for format, want := range map[Format]int{RAR13: -1, RAR15: -1, RAR20: -1, RAR29: 1, RAR50: 1} {
		set := archive(t, &WriterOptions{Format: format, Store: true, VolumeSize: 2000}, sampleFiles()[:1])
		r, err := open(set[1:2], nil)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if r.VolumeNumber != want {
			t.Errorf("%s: expected volume %d, got: %d", formatName(format), want, r.VolumeNumber)
		}
	}
}

// TestRARLABMetadata compares the metadata with rar of RARLAB. It skips without
// rar.
func TestRARLABMetadata(t *testing.T) {
	t.Parallel()
	needRAR(t)
	t.Run("header", func(t *testing.T) {
		t.Parallel()
		// The Writer gives the same records of the times and the owner. The rest
		// of the header differs, because rar writes some numbers with more bytes.
		dir := t.TempDir()
		writeFile(t, dir, "a.txt", []byte("some data"))
		runRAR(t, dir, "a", "-m0", "-ow", "-ts+", "own.rar", "a.txt")
		own := loadFile(t, dir, "own.rar")
		r, err := open([][]byte{own}, nil)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		h := r.Files[0].FileHeader
		if h.Owner == nil || h.Created.IsZero() || h.Accessed.IsZero() {
			t.Errorf("expected an owner and three times, got: %+v", h)
		}
		w, m, err := newMemoryWriter(&WriterOptions{Store: true})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		out, err := w.CreateHeader(&h)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := io.WriteString(out, "some data"); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		p := parser50{source: source{r: bytes.NewReader(own), size: int64(len(own))}, opts: new(ReaderOptions)}
		v, err := p.parse()
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if extra := v.files[0].extra; len(extra) == 0 || !bytes.Contains(m.bytes()[0], extra) {
			t.Errorf("expected the records %x, got: %x", extra, m.bytes()[0])
		}
	})
	t.Run("legacy header", func(t *testing.T) {
		t.Parallel()
		// rar 7.30 adds a file to an archive of RAR 2.9 in the old format.
		const name = "é新.txt"
		dir := t.TempDir()
		writeFile(t, dir, "own.rar", archive(t, &WriterOptions{Format: RAR29, Store: true}, sampleFiles()[1:3])[0])
		writeFile(t, dir, name, []byte("some data"))
		// The file is older than the run of rar.
		old := time.Now().Add(-time.Hour)
		if err := os.Chtimes(filepath.Join(dir, name), old, old); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		runRAR(t, dir, "a", "-m0", "-ow", "own.rar", name)
		own := loadFile(t, dir, "own.rar")
		p := parser15{source: source{r: bytes.NewReader(own), size: int64(len(own))}, opts: new(ReaderOptions)}
		v, err := p.parse()
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		r, err := open([][]byte{own}, nil)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		last := r.Files[len(r.Files)-1]
		if last.Name != name || last.Owner == nil {
			t.Fatalf("expected %q with an owner, got: %+v", name, last.FileHeader)
		}
		w, m, err := newMemoryWriter(&WriterOptions{Format: RAR29, Store: true, Dictionary: 128 << 10})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		out, err := w.CreateHeader(&last.FileHeader)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if _, err := io.WriteString(out, "some data"); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		f, owner := v.files[len(v.files)-1], v.services[len(v.services)-1]
		block := bytes.Clone(own[f.start : owner.start+int64(len(owner.head))])
		block[24] = 29 // rar gives a stored file version 20, and rars 29.
		sum15(block, len(f.head))
		// rar gives the block of the owner the time of its run, and the Writer
		// the time of the file.
		head := block[owner.start-f.start:]
		copy(head[20:24], block[20:24])
		sum15(head, len(owner.head))
		if !bytes.Contains(m.bytes()[0], block) {
			t.Errorf("expected the blocks %x, got: %x", block, m.bytes()[0])
		}
	})
	for format := RAR15; format <= RAR70; format++ {
		for _, o := range []WriterOptions{{}, {Solid: true, Level: 3}, {Password: "p", EncryptHeaders: format >= RAR29}, {VolumeSize: 4000}} {
			o.Format = format
			t.Run(fmt.Sprintf("%s/solid %v password %v volume %d", formatName(format), o.Solid, o.Password != "", o.VolumeSize), func(t *testing.T) {
				t.Parallel()
				checkRARList(t, &o)
			})
		}
	}
}

// checkRARList compares what rar lists of an archive with what went in, and
// lets rar test the data.
func checkRARList(t *testing.T, o *WriterOptions) {
	t.Helper()
	dir := t.TempDir()
	for i, b := range metaArchive(t, o) {
		name := "go.rar"
		if i > 0 && o.VolumeSize != 0 {
			name = fmt.Sprintf("go.r%02d", i-1)
		}
		writeFile(t, dir, name, b)
	}
	runRAR(t, dir, "t", "-y", "-pp", "go.rar")
	out := runRAR(t, dir, "lta", "-y", "-pp", "-v", "go.rar")
	for _, f := range metaFiles(o.Format, o.VolumeSize != 0) {
		h := f.header
		wants := []string{"Name: " + h.Name + "\n", "mtime: " + rarTime(h.Modified)}
		if !h.Created.IsZero() {
			wants = append(wants, "ctime: "+rarTime(h.Created), "atime: "+rarTime(h.Accessed))
		}
		if h.Version != 0 {
			wants = append(wants, fmt.Sprintf("File version: %d", h.Version))
		}
		if h.ACL != nil {
			wants = append(wants, "Name: ACL\n")
		}
		for _, name := range f.order {
			wants = append(wants, "Target: "+name+"\n")
		}
		// rar shows the owner of RAR 5 only.
		if o := h.Owner; o != nil && o.User != "" && !strings.Contains(out, "Name: UOW") {
			wants = append(wants, "Unix owner: "+o.User+":"+o.Group)
		}
		for _, want := range wants {
			if !strings.Contains(out, want) && (o.Format != RAR20 || !strings.HasPrefix(want, "Unix owner")) {
				t.Errorf("%s: expected that rar lists %q, got: %s", h.Name, want, out)
			}
		}
	}
}

// rarTime gives a time as rar lists it.
func rarTime(t time.Time) string {
	return t.Format("2006-01-02 15:04:05") + fmt.Sprintf(",%09d", t.Nanosecond())
}

// TestEncodeName checks which form a name of RAR 1.5 to 4.x gets.
func TestEncodeName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]struct {
		raw     string
		unicode bool
	}{
		"plain.txt":       {"plain.txt", false},
		"bad\xe9.txt":     {"bad\xe9.txt", false},
		"é":               {"é\x00\x01\x00\xe9", true},
		"é\U0001f600.txt": {"é\U0001f600.txt", true}, // rar cannot read it in UTF-16.
	} {
		raw, unicode := encodeName15(name)
		if raw != want.raw || unicode != want.unicode {
			t.Errorf("%q: expected %q and %v, got: %q and %v", name, want.raw, want.unicode, raw, unicode)
		}
	}
}

// FuzzMetadata reads any bytes as an owner and as a name.
func FuzzMetadata(f *testing.F) {
	f.Add([]byte("\x03\x04root\x04root"), "é.txt")
	f.Add([]byte{0x0c, 0x92, 0x21, 0xf7, 0x21}, "aa新a\U0001f600.txt")
	f.Fuzz(func(t *testing.T, data []byte, name string) {
		if o := parseOwner50(data); o != nil {
			err := records(appendOwner50(nil, o), false, func(_ uint64, b []byte) error {
				if got := parseOwner50(b); got == nil || *got != *o {
					t.Fatalf("expected %+v, got: %+v", o, got)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		_ = parseOwner15(data)
		_ = streamName15(data)
		if _, ok := unpackName(name, string(data)); ok && len(data) == 0 {
			t.Fatal("expected no name from no data")
		}
		raw, unicode := encodeName15(name)
		if strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
			return // The reader takes the old name for one with control characters.
		}
		if got := decodeName15([]byte(raw), unicode); got != name {
			t.Fatalf("expected %q, got: %q", name, got)
		}
	})
}
