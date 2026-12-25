package quantum

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// update writes the files of testdata again, from the encoder of the tests.
var update = flag.Bool("update", false, "write the files of testdata again")

// randomTokens returns frames of tokens at random: literals from a set of
// bytes, and matches of every length and offset that the window allows.
func randomTokens(r *rand.Rand, window, count, set int) [][]token {
	frames := make([][]token, 0, count)
	done := 0
	for i := range count {
		size := FrameSize
		if i == count-1 {
			size = 1 + r.IntN(FrameSize)
		}
		var tokens []token
		for left := size; left > 0; {
			t := token{lit: byte(r.IntN(set) * 255 / max(1, set-1))}
			if r.IntN(3) == 0 && done > 0 {
				length := 3 + r.IntN(3)
				if r.IntN(3) == 0 {
					length = 5 + r.IntN(255)
				}
				offset := min(1+r.IntN(1<<r.IntN(window+1)), done)
				if length <= left && allowed(window, length, offset) {
					t = token{length: length, offset: offset}
				}
			}
			tokens = append(tokens, t)
			left -= max(1, t.length)
			done += max(1, t.length)
		}
		frames = append(frames, tokens)
	}
	return frames
}

// decodeAll decodes the frames, each of which must read its bytes to the end
// but for the padding.
func decodeAll(window int, frames [][]byte, sizes []int) ([]byte, error) {
	d, err := NewDecoder(1 << window)
	if err != nil {
		return nil, err
	}
	var out []byte
	for i, f := range frames {
		if out, err = d.Decode(out, f, sizes[i]); err != nil {
			return out, err
		}
		if d.Used() < len(f)-1 || d.Used() > len(f) {
			return out, fmt.Errorf("the decoder used %d bytes of %d", d.Used(), len(f))
		}
	}
	return out, nil
}

// TestDecode decodes streams of random tokens for each window. Where 7z is
// installed, it extracts the same bytes from a cabinet that holds the stream.
func TestDecode(t *testing.T) {
	t.Parallel()
	for window := minWindow; window <= maxWindow; window++ {
		r := rand.New(rand.NewPCG(uint64(window), 1))
		for _, set := range []int{1, 2, 7, 64, 256} {
			tokens := randomTokens(r, window, 4, set)
			frames, sizes := encode(window, tokens)
			var want []byte
			for _, f := range tokens {
				want = expand(want, f)
			}
			got, err := decodeAll(window, frames, sizes)
			if err != nil {
				t.Fatalf("window %d, set %d: expected no error, got: %v", window, set, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("window %d, set %d: expected the %d bytes of the text, got: %d other bytes", window, set, len(want), len(got))
			}
			if got, status := sevenZip(t, cabinet([]file{{"a.bin", len(want)}}, window, frames, sizes)); status > 0 || status == 0 && !bytes.Equal(got, want) {
				t.Fatalf("window %d, set %d: expected 7z to extract the text, got: %d other bytes, status %d", window, set, len(got), status)
			}
		}
	}
}

// sevenZip returns the file of the cabinet c, as 7z extracts it, and the exit
// status of 7z. The status is -1 when 7z is not on PATH.
func sevenZip(t *testing.T, c []byte) (data []byte, status int) {
	t.Helper()
	p, err := exec.LookPath("7z")
	if err != nil || runtime.Compiler == "tinygo" {
		return nil, -1
	}
	f := filepath.Join(t.TempDir(), "a.cab")
	if err := os.WriteFile(f, c, 0o600); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	cmd := exec.Command(p, "x", "-so", f)
	data, err = cmd.Output()
	if cmd.ProcessState == nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return data, cmd.ProcessState.ExitCode()
}

// sampleText is the text of testdata/sample.cab.
func sampleText() []byte {
	var b strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&b, "line %d of the sample of Quantum, %x\n", i, i*7919%10007)
	}
	return []byte(b.String())
}

// TestCAB decodes testdata/sample.cab, a cabinet with four files, one of them
// empty, that Quantum compresses in four frames. 7z extracts the same bytes
// from it. With -update, the test writes it again.
func TestCAB(t *testing.T) {
	t.Parallel()
	const window = 16
	want := sampleText()
	path := filepath.Join("testdata", "sample.cab")
	frames, sizes := encode(window, tokenize(want, window))
	c := cabinet([]file{
		{"sample.txt", 100000},
		{"empty", 0},
		{`dir\sub\second.txt`, 20000},
		{`dir\last.txt`, len(want) - 120000},
	}, window, frames, sizes)
	if *update {
		if err := os.WriteFile(path, c, 0o644); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if !bytes.Equal(b, c) {
		t.Errorf("expected the encoder to write %s, got: other bytes", path)
	}
	d, err := NewDecoder(1 << (b[43] & 0x1F))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	pos := int(binary.LittleEndian.Uint32(b[36:]))
	var got []byte
	for range binary.LittleEndian.Uint16(b[40:]) {
		n := int(binary.LittleEndian.Uint16(b[pos+4:]))
		size := int(binary.LittleEndian.Uint16(b[pos+6:]))
		if got, err = d.Decode(got, b[pos+8:pos+8+n], size); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		pos += 8 + n
	}
	if !bytes.Equal(got, want) {
		t.Errorf("expected the %d bytes of the sample, got: %d other bytes", len(want), len(got))
	}
	if got, status := sevenZip(t, b); status > 0 || status == 0 && !bytes.Equal(got, want) {
		t.Errorf("expected 7z to extract the sample, got: %d other bytes, status %d", len(got), status)
	}
}

// TestSmallCABs writes the two small cabinets of testdata again, with -update,
// or else makes sure that the encoder still writes them. The tests of
// walk/format/archive extract them. cabextract extracts end.cab, whose first
// frame has padding, and whose last frame lacks its last 2 bytes. It fails on
// window.cab, a valid cabinet with a window of 1024 bytes, because a match
// passes the end of the window and a later one starts before it. 7z does the
// opposite.
func TestSmallCABs(t *testing.T) {
	t.Parallel()
	line := make([]token, 0, 30)
	for _, c := range []byte("abcdefghijklmnopqrstuvwxyz012\n") {
		line = append(line, token{lit: c})
	}
	fill := func(tokens []token, n int) []token {
		for size := len(expand(nil, tokens)); size < n; {
			k := min(259, n-size)
			if k < 5 {
				k = 1
				tokens = append(tokens, token{lit: '.'})
			} else {
				tokens = append(tokens, token{length: k, offset: 30})
			}
			size += k
		}
		return tokens
	}
	last := append(slices.Clone(line), token{length: 40, offset: 30}, token{lit: '!'})
	frames, sizes := encode(15, [][]token{fill(slices.Clone(line), FrameSize), last})
	frames[0] = append(frames[0], 1, 2, 3)
	frames[1] = frames[1][:len(frames[1])-2]
	end := cabinet([]file{{"one.txt", 20000}, {"two.txt", FrameSize - 20000 + sizes[1]}}, 15, frames, sizes)

	tokens := append(fill(slices.Clone(line), 1020), token{length: 9, offset: 30}, token{length: 5, offset: 60})
	frames, sizes = encode(10, [][]token{tokens})
	window := cabinet([]file{{"window.txt", sizes[0]}}, 10, frames, sizes)
	for name, c := range map[string][]byte{"end.cab": end, "window.cab": window} {
		path := filepath.Join("testdata", name)
		if *update {
			if err := os.WriteFile(path, c, 0o644); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if !bytes.Equal(b, c) {
			t.Errorf("expected the encoder to write %s, got: other bytes", path)
		}
	}
	if got, status := sevenZip(t, window); status > 0 || status == 0 && !bytes.Equal(got, expand(nil, tokens)) {
		t.Errorf("expected 7z to extract window.cab, got: %d bytes, status %d", len(got), status)
	}
}

// TestAhead holds the count of the bytes that a decoder of words takes. A
// frame of one literal reads 16 bits and then 2 or 3 for the selector and 6
// for the literal, so it takes 2 words, and uses 4 bytes.
func TestAhead(t *testing.T) {
	t.Parallel()
	d, err := NewDecoder(1 << 10)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err := d.Decode(nil, newEncoder(10).frame([]token{{lit: 'a'}}), 1); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if d.Used() != 4 && d.Used() != 3 || d.Used()+d.Ahead() != 4 {
		t.Errorf("expected 4 bytes in all, got: %d and %d", d.Used(), d.Ahead())
	}
	total := d.Used() + d.Ahead()
	for i := range 3 {
		d.Skip(1)
		if got := (d.Used() + i + 1 + d.Ahead()) &^ 1; got != (max(total, d.Used()+i+1)+1)&^1 {
			t.Errorf("skip %d: expected whole words, got: %d bytes", i+1, got)
		}
	}
}

// TestCorrupt decodes frames that Quantum does not allow. 7z fails on each
// one too.
func TestCorrupt(t *testing.T) {
	t.Parallel()
	const window = 15
	lits := make([]token, 100)
	for i := range lits {
		lits[i].lit = byte('a' + i%20)
	}
	match := func(length, offset int) []token {
		return append(slices.Clone(lits), token{length: length, offset: offset})
	}
	for _, tt := range []struct {
		name   string
		tokens []token
		cut    int // the bytes that the frame lacks
		want   string
	}{
		{"a match from before the start", match(3, 101), 0, "a match starts 101 bytes back, before the start of the data"},
		{"a frame that lacks 2 bytes", lits, 2, "the frame ends early"},
		{"a frame with one byte", lits, 1 << 20, "the frame ends early"},
	} {
		e := newEncoder(window)
		f := e.frame(tt.tokens)
		n := 0
		for _, k := range tt.tokens {
			n += max(1, k.length)
		}
		f = f[:max(1, len(f)-tt.cut)]
		d, err := NewDecoder(1 << window)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		out, err := d.Decode([]byte("x"), f, n)
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), tt.want) || string(out) != "x" {
			t.Errorf("%s: expected %q, got: %d bytes, %v", tt.name, tt.want, len(out), err)
		}
		if _, err := d.Decode(nil, f, 0); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: expected the stream to stay broken, got: %v", tt.name, err)
		}
		d.Reset()
		if _, err := d.Decode(nil, newEncoder(window).frame(lits), 100); err != nil {
			t.Errorf("%s: expected no error after a reset, got: %v", tt.name, err)
		}
		// An older 7z, such as that of Ubuntu 24.04, writes the bytes that it
		// decoded, and also fails.
		if got, status := sevenZip(t, cabinet([]file{{"a.bin", n}}, window, [][]byte{f}, []int{n})); status == 0 {
			t.Errorf("%s: expected 7z to fail, got: %d bytes", tt.name, len(got))
		}
	}
}

// TestOverrun decodes a part of a frame whose last match passes the end of the
// part, and then stops at a match that the function of OnMatch refuses.
func TestOverrun(t *testing.T) {
	t.Parallel()
	d, err := NewDecoder(1 << 10)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	f := newEncoder(10).frame([]token{{lit: 'a'}, {lit: 'b'}, {length: 9, offset: 2}, {lit: 'c'}})
	for n, want := range map[int]string{5: "ababa 6", 11: "abababababa 0", 12: "abababababac 0"} {
		d.Reset()
		out, err := d.Decode(nil, f, n)
		if got := fmt.Sprintf("%s %d", out, d.Overrun()); err != nil || got != want {
			t.Errorf("%d bytes: expected %q, got: %q, %v", n, want, got, err)
		}
	}
	d.Reset()
	var got string
	d.OnMatch(func(pos int64, length, offset int) bool {
		got = fmt.Sprint(pos, length, offset)
		return false
	})
	if _, err := d.Decode(nil, f, 12); !errors.Is(err, ErrCorrupt) || got != "2 9 2" {
		t.Errorf("expected %v and %q, got: %v and %q", ErrCorrupt, "2 9 2", err, got)
	}
}

func TestArguments(t *testing.T) {
	t.Parallel()
	for _, size := range []int{-1, 0, 1 << 9, 1<<10 + 1, 1 << 22} {
		if _, err := NewDecoder(size); err == nil {
			t.Errorf("window %d: expected an error, got: %v", size, err)
		}
	}
	d, err := NewDecoder(1 << 10)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, n := range []int{-1, FrameSize + 1} {
		if _, err := d.Decode(nil, make([]byte, 100), n); err == nil || errors.Is(err, ErrCorrupt) {
			t.Errorf("%d bytes: expected an error of the argument, got: %v", n, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	frames, sizes := encode(15, [][]token{{{lit: 'a'}, {length: 40, offset: 1}, {lit: 'b'}, {length: 3, offset: 2}}})
	f.Add(uint8(5), frames[0], uint16(sizes[0]))
	f.Add(uint8(0), []byte{}, uint16(1))
	f.Add(uint8(0), []byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, window uint8, src []byte, n uint16) {
		d, err := NewDecoder(1 << (minWindow + window%12))
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		size := int(n) % (FrameSize + 1)
		for range 3 {
			out, err := d.Decode(nil, src, size)
			switch {
			case err != nil && (!errors.Is(err, ErrCorrupt) || len(out) != 0):
				t.Fatalf("expected %v, got: %d bytes, %v", ErrCorrupt, len(out), err)
			case err == nil && (len(out) != size || d.Used() > len(src)):
				t.Fatalf("expected %d bytes, got: %d, from %d of %d", size, len(out), d.Used(), len(src))
			}
		}
	})
}

func BenchmarkDecode(b *testing.B) {
	text := sampleText()
	frames, sizes := encode(16, tokenize(text, 16))
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		if _, err := decodeAll(16, frames, sizes); err != nil {
			b.Fatalf("expected no error, got: %v", err)
		}
	}
}
