package engine_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xo/magic/internal/engine"
	"github.com/xo/magic/internal/rules"
	"github.com/xo/magic/internal/table"
)

// fuzzFlags are the flags that a fuzzer can set. The others choose what a
// path means.
const fuzzFlags = engine.Continue | engine.Raw | engine.Error | engine.NoDesc | noChecks

// noChecks turns off every detector.
const noChecks = engine.NoCheckCompress | engine.NoCheckTar | engine.NoCheckSoft | engine.NoCheckAppType |
	engine.NoCheckELF | engine.NoCheckText | engine.NoCheckCDF | engine.NoCheckCSV | engine.NoCheckTokens |
	engine.NoCheckEncoding | engine.NoCheckJSON | engine.NoCheckSIMH

// detectTwice runs e on data twice. It fails when the answers differ, when
// the engine changes data, and when a run takes more than 5 seconds.
func detectTwice(t *testing.T, e *engine.Engine, data []byte, flags engine.Flags) {
	t.Helper()
	in := bytes.Clone(data)
	var first string
	var firstErr error
	for i := range 2 {
		start := time.Now()
		// The reader of ELF files needs the whole file, so this is not
		// BufferContext.
		s, err := e.ReaderAtContext(context.Background(), bytes.NewReader(data), int64(len(data)), engine.Call{Flags: flags})
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("expected an answer in 5s, got one after: %v", d)
		}
		if i == 0 {
			first, firstErr = s, err
		} else if s != first || (err == nil) != (firstErr == nil) {
			t.Errorf("expected %q, %v again, got: %q, %v", first, firstErr, s, err)
		}
	}
	s, err := e.Buffer(data, flags)
	if err != nil && s != "" {
		t.Errorf("expected no text with the error %v, got: %q", err, s)
	}
	if !bytes.Equal(in, data) {
		t.Errorf("expected the same data after a detection, got other data")
	}
}

// addSamples adds the small samples of testdata to the seeds.
func addSamples(f *testing.F, add func([]byte)) {
	f.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "..", "testdata", "*"))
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
		add(b)
	}
}

// elfSeed returns an ELF file with a program header, two notes and two
// section headers. class is 1 for 32 bits and 2 for 64 bits, and data is 1
// for little-endian and 2 for big-endian, as order is.
func elfSeed(order binary.AppendByteOrder, class, data byte) []byte {
	b := []byte{0x7f, 'E', 'L', 'F', class, data, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	header, program, section := 64, 56, 64
	word := func(v int) {
		if class == 2 {
			b = order.AppendUint64(b, uint64(v))
		} else {
			b = order.AppendUint32(b, uint32(v))
		}
	}
	if class == 1 {
		header, program, section = 52, 32, 40
	}
	note := header + program + 2*section
	half := func(v ...int) {
		for _, v := range v {
			b = order.AppendUint16(b, uint16(v))
		}
	}
	long := func(v ...int) {
		for _, v := range v {
			b = order.AppendUint32(b, uint32(v))
		}
	}
	half(3, 62)
	long(1)
	word(0x1000)
	word(header)
	word(header + program)
	long(0)
	half(header, program, 1, section, 2, 1)
	// The program header of the note.
	const size = 32
	long(4)
	if class == 2 {
		long(4)
	}
	word(note)
	word(0)
	word(0)
	word(size)
	word(size)
	if class == 1 {
		long(4)
	}
	word(4)
	// A section of notes, and the section of names.
	for _, typ := range []int{7, 3} {
		long(1, typ)
		word(0)
		word(0)
		word(note)
		word(size)
		long(0, 0)
		word(4)
		word(0)
	}
	// The note of the version of the system, and a build identifier.
	long(4, 16, 1)
	b = append(b, "GNU\x00"...)
	long(0, 3, 2, 0)
	return b
}

// tarSeed returns a tar archive with one file.
func tarSeed(f *testing.F) []byte {
	f.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: 5}); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	if _, err := w.Write([]byte("hello")); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	if err := w.Close(); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	return buf.Bytes()
}

// textSeeds are the seeds of the detectors of text.
var textSeeds = []string{
	`{"a": [1, -2.5e3, true, null, "\u00e9"], "b": {}}`, "{\"a\": 1}\n{\"a\": 2}\n",
	"a,b,c\n1,\"2,\"\"3\",4\n5,6,7\n", "caf\xc3\xa9\n", "caf\xe9\n", "\xff\xfea\x00b\x00", "\xfe\xff\x00a\x00b",
	"\xff\xfe\x00\x00a\x00\x00\x00", "+/v8-", "\x1b[1mbold\x1b[0m\r\nline\r", "\xc8\x85\x93\x93\x96\x25",
	"#!/bin/sh\necho\n", "\x04\x00\x00\x00abcd\x04\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff",
}

// FuzzDetectors runs each detector of a format that rules cannot read, one
// at a time and without rules, on hostile data. It fails on a panic, on a
// detection that takes long, and on two answers for the same data. Run it
// longer with this command:
//
//	go test -fuzz FuzzDetectors -fuzztime 10m -fuzzminimizetime 1x ./internal/engine
func FuzzDetectors(f *testing.F) {
	checks := []engine.Flags{
		engine.NoCheckTar, engine.NoCheckELF, engine.NoCheckCDF, engine.NoCheckJSON, engine.NoCheckCSV, engine.NoCheckSIMH,
		engine.NoCheckText | engine.NoCheckEncoding, engine.NoCheckText | engine.NoCheckEncoding | engine.NoCheckTokens,
	}
	add := func(b []byte) {
		for i := range checks {
			f.Add(b, uint8(i), uint32(0))
		}
	}
	f.Add(tarSeed(f), uint8(0), uint32(0))
	for class := range byte(2) {
		f.Add(elfSeed(binary.LittleEndian, class+1, 1), uint8(1), uint32(0))
		f.Add(elfSeed(binary.BigEndian, class+1, 2), uint8(1), uint32(0))
	}
	addSamples(f, func(b []byte) {
		if bytes.HasPrefix(b, []byte("\xd0\xcf\x11\xe0")) {
			f.Add(b, uint8(2), uint32(0))
			f.Add(b, uint8(2), uint32(engine.Mime))
		}
	})
	for _, s := range textSeeds {
		add([]byte(s))
	}
	e := engine.New(&rules.Table{})
	f.Fuzz(func(t *testing.T, data []byte, check uint8, flags uint32) {
		// The number of the check turns one detector on.
		fl := engine.Flags(flags) & fuzzFlags &^ noChecks
		detectTwice(t, e, data, fl|noChecks&^checks[int(check)%len(checks)])
	})
}

// FuzzRules compiles hostile rules and runs them on hostile data.
//
//	go test -fuzz FuzzRules -fuzztime 10m -fuzzminimizetime 1x ./internal/engine
func FuzzRules(f *testing.F) {
	data := []byte("FEAT\x05hello\x00\x08\x00\x00\x00w\x00o\x00 17\n\x30\x03\x02\x01\x05\x01\x02\x03\x04\x05\x06\x07\x08")
	for _, r := range []string{
		"0\tstring/c\tfeat\tone\n>(11.l+(-4))\tleshort%3\t>1\t%d\n>>&(&2,S*2)\tuquad~\t!5\t%#llx\n",
		"0\tsearch/20/wWcCT\th\\ e\tone\n>&0\tregex/4l/s\t[a-z]+(l|o){2}\t%s\n>-4\tpstring/HJ\t>\\0\t%.4s\n>4\tpstring\tx\t%s\n",
		"0\tname\tpart\n>0\tdouble\t<1.5e-3\t%g\n>8\tfloat*2\tx\t%f\n0\tubyte\tx\n>1\tuse\t\\^part\n>1\tindirect/r\tx\n",
		"0\tguid\tx\t%s\n>26\tder\tseq\tseq\n>>&0\tder\tint1=05\tint\n>0\tdefault\tx\tother\n>0\tclear\tx\n",
		"0\tbestring16/T\tx\ttext %s\n>21\toctal\t17\tseventeen\n>0\tbeqwdate\tx\t%s\n>0\tlemsdosdate\tx\t%s\n>0\toffset\tx\t%lld\n",
	} {
		f.Add([]byte(r), data, uint32(0))
		f.Add([]byte(r), data, uint32(engine.Continue|engine.Raw))
	}
	f.Fuzz(func(t *testing.T, text, data []byte, flags uint32) {
		db, err := rules.Compile([]rules.File{{Name: "fuzz", Data: text}})
		if err != nil {
			return
		}
		rs, err := rules.UnmarshalTable(db.MarshalTable())
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		detectTwice(t, engine.New(rs), data, engine.Flags(flags)&fuzzFlags)
	})
}

// FuzzDetect runs the rules of file and every detector on hostile data.
//
//	go test -fuzz FuzzDetect$ -fuzztime 10m -fuzzminimizetime 1x ./internal/engine
func FuzzDetect(f *testing.F) {
	db, err := table.Load()
	if err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	e := engine.New(db)
	add := func(b []byte) {
		f.Add(b, uint32(0))
		f.Add(b, uint32(engine.Continue))
	}
	addSamples(f, func(b []byte) {
		// A rule reads the start of the data, and the fuzzer is quicker with
		// short data.
		add(b[:min(len(b), 4096)])
	})
	add([]byte(strings.Join(textSeeds, "\n")))
	add(tarSeed(f))
	add(elfSeed(binary.LittleEndian, 2, 1))
	f.Fuzz(func(t *testing.T, data []byte, flags uint32) {
		detectTwice(t, e, data, engine.Flags(flags)&fuzzFlags)
	})
}
