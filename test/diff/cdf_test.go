package diff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/xo/magic/internal/engine"
	"github.com/xo/magic/internal/table"
	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
)

// TestCompoundMatchesTheOracle holds the reader of Compound Files to
// libmagic on files whose streams it cannot read. file_trycdf decides by
// errno whether it names a summary that it cannot read, and a stream of
// length 0 sets no errno. Each Compound File of the corpus gives a copy for
// each way to damage each entry of its directory, and copies with random
// bytes changed in its header, its directory and its tables.
func TestCompoundMatchesTheOracle(t *testing.T) {
	o := oracle.Open(t)
	db, err := table.Load()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	e := engine.New(db)
	originals, err := corpus.Originals()
	if err != nil {
		t.Fatal(err)
	}
	var inputs []corpus.Input
	files := 0
	for _, in := range originals {
		if copies := damagedCompounds(in, 60); copies != nil {
			files++
			inputs = append(inputs, copies...)
		}
	}
	if files == 0 {
		t.Fatal("expected a Compound File in the corpus, got: none")
	}
	flags := []engine.Flags{engine.None, engine.Continue, engine.MimeType, engine.Mime, engine.Extension}
	var diffs []string
	answers := map[string]int{}
	for _, in := range inputs {
		for _, f := range flags {
			want, err := o.Buffer(in.Data, int(f))
			if err != nil {
				t.Fatal(err)
			}
			if f == engine.None {
				answers[want.Text]++
			}
			got, gerr := e.Buffer(in.Data, f)
			if d := compare(want, got, gerr); d != "" {
				diffs = append(diffs, fmt.Sprintf("%s, flags 0x%x: %s", in.Name, int(f), d))
			}
		}
	}
	t.Logf("%d files, %d copies, %d questions, %d descriptions", files, len(inputs), len(inputs)*len(flags), len(answers))
	for i, d := range diffs {
		if i == 20 {
			t.Errorf("and %d more", len(diffs)-i)
			break
		}
		t.Error(d)
	}
}

// damagedCompounds returns damaged copies of in, with n of them random, or
// nil when in is not a Compound File whose directory it can read.
func damagedCompounds(in corpus.Input, n int) []corpus.Input {
	const (
		header, entry        = 512, 128
		typ, first, size     = 66, 116, 120
		endOfChain, tooLarge = 0xFFFFFFFE, 0x7FFFFFF0
	)
	le := binary.LittleEndian
	if len(in.Data) < header || !bytes.HasPrefix(in.Data, []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")) || in.Data[30] > 12 {
		return nil
	}
	sector := 1 << in.Data[30]
	dir := (int(le.Uint32(in.Data[48:])) + 1) * sector
	if dir < sector || dir+sector > len(in.Data) {
		return nil
	}
	var out []corpus.Input
	add := func(name string, change func([]byte)) {
		b := slices.Clone(in.Data)
		change(b)
		out = append(out, corpus.Input{Name: in.Name + "~" + name, Data: b})
	}
	empty := func(b []byte, at int) { le.PutUint32(b[at+size:], 0) }
	streams := []int{}
	// The first two sectors of the directory, when they follow each other.
	for at := dir; at < min(dir+2*sector, len(in.Data)-entry+1); at += entry {
		if in.Data[at+typ] == 0 || in.Data[at+typ] > 5 {
			continue
		}
		k := (at - dir) / entry
		streams = append(streams, at)
		add(fmt.Sprintf("entry%d-empty", k), func(b []byte) { empty(b, at) })
		add(fmt.Sprintf("entry%d-end", k), func(b []byte) { le.PutUint32(b[at+first:], endOfChain) })
		add(fmt.Sprintf("entry%d-far", k), func(b []byte) { le.PutUint32(b[at+first:], tooLarge) })
		add(fmt.Sprintf("entry%d-long", k), func(b []byte) { le.PutUint32(b[at+size:], 1<<20) })
		add(fmt.Sprintf("entry%d-type", k), func(b []byte) { b[at+typ] = 0 })
		// The stream HWP looks for first, so that errno is not that of a
		// stream that is not there.
		add(fmt.Sprintf("entry%d-fileheader", k), func(b []byte) {
			clear(b[at : at+64])
			for i, c := range "FileHeader" {
				b[at+2*i] = byte(c)
			}
			for _, s := range streams {
				empty(b, s)
			}
		})
	}
	add("all-empty", func(b []byte) {
		for _, s := range streams {
			empty(b, s)
		}
	})
	rng := rand.New(rand.NewPCG(0x636466, uint64(len(in.Data))))
	for i := range n {
		add(fmt.Sprintf("random%d", i), func(b []byte) {
			spans := [][2]int{{24, header}, {dir, min(dir+2*sector, len(b))}, {header, len(b)}}
			s := spans[i%len(spans)]
			for range 1 + rng.IntN(6) {
				b[s[0]+rng.IntN(s[1]-s[0])] = byte(rng.Uint32())
			}
		})
	}
	return out
}
