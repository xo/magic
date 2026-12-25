package huffcdic

import (
	"bytes"
	"encoding/binary"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// update writes the book of testdata again, from the compressor of the tests.
var update = flag.Bool("update", false, "write the book of testdata again")

// The fields of the MOBI header that the test uses, as offsets in record 0.
const (
	mobiHuffRecord = 0x70 // the number of the HUFF record
	mobiHuffCount  = 0x74 // the number of HUFF and CDIC records
	mobiExtraFlags = 0xF2 // the trailing entries of the text records
)

// words splits text after each space, and returns the words and their
// number.
func words(text []byte) ([]string, map[string]int) {
	var out []string
	count := map[string]int{}
	for _, w := range bytes.SplitAfter(text, []byte(" ")) {
		if len(w) > 0 {
			out = append(out, string(w))
			count[string(w)]++
		}
	}
	return out, count
}

// lengths returns the length of a Huffman code for each of the frequencies
// freq, which go down.
func lengths(freq []int) []int {
	type node struct{ weight, parent int }
	nodes := make([]node, 0, 2*len(freq))
	live := make([]int, 0, len(freq))
	for i, f := range freq {
		nodes = append(nodes, node{weight: f, parent: -1})
		live = append(live, i)
	}
	for len(live) > 1 {
		slices.SortStableFunc(live, func(a, b int) int { return nodes[a].weight - nodes[b].weight })
		id := len(nodes)
		nodes = append(nodes, node{weight: nodes[live[0]].weight + nodes[live[1]].weight, parent: -1})
		nodes[live[0]].parent, nodes[live[1]].parent = id, id
		live = append(live[2:], id)
	}
	out := make([]int, len(freq))
	for i := range out {
		for p := nodes[i].parent; p >= 0; p = nodes[p].parent {
			out[i]++
		}
	}
	// Equal frequencies can get their lengths in another order.
	slices.Sort(out)
	return out
}

// compressText compresses each of the text records recs with one HUFF record
// and CDIC records of up to 64 phrases. A phrase is a word, or two words that
// often follow one another, which hold the codes of the words.
func compressText(t *testing.T, recs [][]byte) (*book, [][]byte) {
	t.Helper()
	type pair [2]string
	single := map[string]int{}
	pairs := map[pair]int{}
	split := make([][]string, len(recs))
	for i, rec := range recs {
		var count map[string]int
		split[i], count = words(rec)
		for w, n := range count {
			single[w] += n
		}
		for k := 0; k+1 < len(split[i]); k++ {
			pairs[pair{split[i][k], split[i][k+1]}]++
		}
	}
	// The records as phrases. A phrase of one word has an empty second word.
	used := map[pair]int{}
	for w := range single {
		used[pair{w}] = 1
	}
	items := make([][]pair, len(recs))
	for i, ws := range split {
		for k := 0; k < len(ws); k++ {
			p := pair{ws[k]}
			if k+1 < len(ws) && pairs[pair{ws[k], ws[k+1]}] >= 3 {
				p[1] = ws[k+1]
				k++
			}
			items[i] = append(items[i], p)
			used[p]++
		}
	}
	order := make([]pair, 0, len(used))
	for p := range used {
		order = append(order, p)
	}
	slices.SortFunc(order, func(a, b pair) int {
		if used[a] != used[b] {
			return used[b] - used[a]
		}
		return slices.Compare(a[:], b[:])
	})
	index := map[pair]int{}
	freq := make([]int, len(order))
	for i, p := range order {
		index[p], freq[i] = i, used[p]
	}
	phrases := make([]entry, len(order))
	for i, p := range order {
		phrases[i] = entry{text: p[0]}
		if p[1] != "" {
			phrases[i] = entry{codes: []int{index[pair{p[0]}], index[pair{p[1]}]}}
		}
	}
	b := build(t, lengths(freq), phrases, 6)
	out := make([][]byte, len(recs))
	for i, ps := range items {
		var codes []int
		for _, p := range ps {
			codes = append(codes, index[p])
		}
		out[i] = b.encode(codes)
	}
	return b, out
}

// text returns the text records of the book of the tests, of 4096 bytes
// each, from a fixed seed.
func text() [][]byte {
	vocabulary := []string{"a", "phrase", "of", "the", "book", "holds", "codes", "record", "dictionary", "and", "Huffman", "table", "é", "straße", "naïve", "<b>", "</b>", "&amp;"}
	seed := uint32(17480)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>8) % n
	}
	b := []byte("<html><head><guide></guide></head><body><p>")
	for len(b) < 9000 {
		if next(40) == 0 {
			b = append(b, "</p><p>"...)
			continue
		}
		// The first words of the vocabulary are more frequent.
		b = append(b, vocabulary[next(1+next(len(vocabulary)))]...)
		b = append(b, ' ')
	}
	b = append(b, "</p></body></html>"...)
	return slices.Collect(slices.Chunk(b, 4096))
}

// mobi returns a MOBI book that holds the text records recs with HUFF/CDIC.
// Its record 0 has a MOBI header of version 6, with no EXTH record.
func mobi(t *testing.T, recs [][]byte) []byte {
	t.Helper()
	be := binary.BigEndian
	hc, texts := compressText(t, recs)
	const title = "Sample book"
	const header = 232 // the length of the MOBI header
	head := make([]byte, 16+header, 16+header+len(title)+4)
	size := 0
	for _, r := range recs {
		size += len(r)
	}
	be.PutUint16(head, 17480)
	be.PutUint32(head[4:], uint32(size))
	be.PutUint16(head[8:], uint16(len(recs)))
	be.PutUint16(head[10:], 4096)
	copy(head[16:], "MOBI")
	be.PutUint32(head[20:], header)
	be.PutUint32(head[24:], 2)     // a book
	be.PutUint32(head[28:], 65001) // UTF-8
	be.PutUint32(head[32:], 1)     // the unique identifier
	be.PutUint32(head[36:], 6)     // the version
	for i := 40; i < 80; i += 4 {
		be.PutUint32(head[i:], 0xFFFFFFFF) // no index
	}
	be.PutUint32(head[80:], uint32(1+len(recs))) // the first record that is not text
	be.PutUint32(head[84:], uint32(len(head)))
	be.PutUint32(head[88:], uint32(len(title)))
	be.PutUint32(head[92:], 9) // English
	be.PutUint32(head[104:], 6)
	be.PutUint32(head[108:], uint32(1+len(recs))) // the first image
	be.PutUint32(head[mobiHuffRecord:], uint32(1+len(recs)))
	be.PutUint32(head[mobiHuffCount:], uint32(1+len(hc.cdics)))
	be.PutUint32(head[168:], 0xFFFFFFFF) // no DRM
	be.PutUint32(head[244:], 0xFFFFFFFF) // no INDX record
	head = append(head, title...)
	head = append(head, make([]byte, 4)...)

	records := append([][]byte{head}, texts...)
	records = append(records, hc.huff)
	records = append(records, hc.cdics...)
	records = append(records, []byte{0xE9, 0x8E, 0x0D, 0x0A})
	b := make([]byte, 78+8*len(records)+2)
	copy(b, "Sample_book")
	copy(b[60:], "BOOKMOBI")
	be.PutUint16(b[76:], uint16(len(records)))
	for i, r := range records {
		be.PutUint32(b[78+8*i:], uint32(len(b)))
		be.PutUint32(b[82+8*i:], uint32(i))
		b = append(b, r...)
	}
	return b
}

// TestMOBI reads testdata/sample.mobi, a MOBI book that the tests wrote with
// HUFF/CDIC, and decodes its text. calibre 9.19.0 reads the same text from
// it. With -update, the test writes the book again.
func TestMOBI(t *testing.T) {
	t.Parallel()
	recs := text()
	path := filepath.Join("testdata", "sample.mobi")
	if *update {
		if err := os.WriteFile(path, mobi(t, recs), 0o644); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	be := binary.BigEndian
	record := func(i uint32) []byte {
		end := uint32(len(b))
		if i+1 < uint32(be.Uint16(b[76:])) {
			end = be.Uint32(b[78+8*(i+1):])
		}
		return b[be.Uint32(b[78+8*i:]):end]
	}
	head := record(0)
	if typ := be.Uint16(head); typ != 17480 {
		t.Fatalf("expected the compression type 17480, got: %d", typ)
	}
	if flags := be.Uint16(head[mobiExtraFlags:]); flags != 0 {
		t.Fatalf("expected no trailing entries, got: %#x", flags)
	}
	first := be.Uint32(head[mobiHuffRecord:])
	var cdics [][]byte
	for i := uint32(1); i < be.Uint32(head[mobiHuffCount:]); i++ {
		cdics = append(cdics, record(first+i))
	}
	if len(cdics) < 2 {
		t.Errorf("expected 2 CDIC records or more, got: %d", len(cdics))
	}
	d, err := New(record(first), cdics)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if n := int(be.Uint16(head[8:])); n != len(recs) {
		t.Fatalf("expected %d text records, got: %d", len(recs), n)
	}
	for i, want := range recs {
		got, err := d.Decode(nil, record(uint32(1+i)), 4096)
		if err != nil {
			t.Fatalf("record %d: expected no error, got: %v", 1+i, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("record %d: expected %d bytes of text, got: %d bytes that differ from them", 1+i, len(want), len(got))
		}
	}
}
