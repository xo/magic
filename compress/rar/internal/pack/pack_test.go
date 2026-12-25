package pack

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/xo/magic/compress/rar/internal/gang"
	"github.com/xo/magic/compress/rar/internal/unpack"
)

// sample is a named input.
type sample struct {
	name string
	data []byte
}

func textLike(rng *rand.Rand, n int) []byte {
	words := make([]string, 3000)
	for i := range words {
		w := make([]byte, 2+rng.Intn(9))
		for j := range w {
			w[j] = "etaoinshrdlucmfwypvbgkjqxz"[min(rng.Intn(26), rng.Intn(26))]
		}
		words[i] = string(w)
	}
	var b []byte
	for len(b) < n {
		b = append(b, words[min(rng.Intn(3000), rng.Intn(3000), rng.Intn(3000))]...)
		switch rng.Intn(14) {
		case 0:
			b = append(b, ". "...)
		case 1:
			b = append(b, '\n')
		case 2:
			b = strconv.AppendInt(append(b, ' '), int64(rng.Intn(1000)), 10)
			b = append(b, ' ')
		default:
			b = append(b, ' ')
		}
	}
	return b[:n]
}

func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

// wavLike is a walk of 16-bit samples in channels.
func wavLike(rng *rand.Rand, n, channels int) []byte {
	b := make([]byte, 0, n+8)
	at := make([]int, channels)
	speed := make([]int, channels)
	for len(b) < n {
		for c := range at {
			speed[c] += rng.Intn(41) - 20 - speed[c]/16 - at[c]/256
			at[c] = max(min(at[c]+speed[c], 32767), -32768)
			b = binary.LittleEndian.AppendUint16(b, uint16(at[c]))
		}
	}
	return b[:n]
}

// bitmapLike is rows of three smooth colors.
func bitmapLike(rng *rand.Rand, n, width int) []byte {
	b := make([]byte, n)
	for i := range b {
		up, left := 128, 128
		if i >= width*3 {
			up = int(b[i-width*3])
		}
		if i >= 3 {
			left = int(b[i-3])
		}
		b[i] = byte((up+left)/2 + rng.Intn(5) - 2)
	}
	return b
}

// codeLike has calls to a few targets between bytes of code.
func codeLike(rng *rand.Rand, n int) []byte {
	ops := []string{"\x55\x89\xe5", "\x83\xec\x18", "\x8b\x45\x08", "\x89\x04\x24", "\xc9\xc3", "\x90", "\x85\xc0\x74\x0a", "\x0f\xb6\x00", "\x31\xc0", "\x5d\xc3"}
	targets := make([]int, 60)
	for i := range targets {
		targets[i] = rng.Intn(max(n, 1))
	}
	var b []byte
	for len(b) < n {
		if rng.Intn(5) == 0 {
			b = append(b, byte(0xe8+min(rng.Intn(6), 1)&rng.Intn(2)))
			b = binary.LittleEndian.AppendUint32(b, uint32(targets[rng.Intn(len(targets))]-len(b)-4))
			continue
		}
		b = append(b, ops[min(rng.Intn(len(ops)), rng.Intn(len(ops)))]...)
		if rng.Intn(3) == 0 {
			b = append(b, byte(rng.Intn(64)*4))
		}
	}
	return b[:n]
}

func join(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// packed is an Output that keeps every member.
type packed struct {
	data    [][]byte
	results []Result
}

func newPacked(n int) *packed {
	return &packed{data: make([][]byte, n), results: make([]Result, n)}
}

func (p *packed) Write(i int, b []byte) error {
	p.data[i] = append(p.data[i], b...)
	return nil
}

func (p *packed) Close(i int, r Result) error {
	if !r.Store && int64(len(p.data[i])) != r.Packed {
		return fmt.Errorf("expected %d bytes, got: %d", r.Packed, len(p.data[i]))
	}
	p.results[i] = r
	return nil
}

// packAll packs files in memory.
func packAll(o Options, files [][]byte) (*Packer, *packed, error) {
	members := make([]Member, len(files))
	for i, b := range files {
		members[i].Size = int64(len(b))
	}
	p, err := New(o, members)
	if err != nil {
		return nil, nil, err
	}
	out := newPacked(len(files))
	err = p.Pack(func(i int) (io.ReaderAt, error) { return bytes.NewReader(files[i]), nil }, out)
	return p, out, err
}

var formats = [...]string{"rar14", "rar15", "rar20", "rar29", "rar30", "rar40"}

// cliArgs gives the arguments of rars for options.
func (o *Options) cliArgs() []string {
	args := []string{"--format", formats[o.Format]}
	if o.Level >= 0 {
		args = append(args, "--level", strconv.Itoa(o.Level))
	}
	if o.Solid {
		args = append(args, "--solid")
	}
	if o.Dict != 0 {
		args = append(args, "--dict-size", strconv.FormatInt(o.Dict>>10, 10)+"k")
	}
	if o.Method == MethodPPMd {
		args = append(args, "--ppmd")
	}
	if o.Search == SearchNone {
		args = append(args, "--no-filter")
	}
	if o.Search == SearchNamed {
		n := strconv.Itoa(o.Filter.Channels)
		switch o.Filter.Kind {
		case FilterDelta:
			args = append(args, "--delta-filter", n)
		case FilterAudio:
			args = append(args, "--audio-filter", n)
		case FilterRGB:
			args = append(args, "--rgb-filter", strconv.Itoa(o.Filter.Width))
		case FilterE8:
			args = append(args, "--e8-filter")
		case FilterE8E9:
			args = append(args, "--e8e9-filter")
		case FilterItanium:
			args = append(args, "--itanium-filter")
		}
	}
	return args
}

func (o *Options) name() string {
	return strings.ReplaceAll(strings.Join(o.cliArgs(), " "), "--", "")
}

// goldenCase is a group of members with one line in testdata/golden.txt.
type goldenCase struct {
	opts  Options
	files []sample
}

// quickFiles has a member of each kind, and one of each way to decide.
func quickFiles() []sample {
	rng := rand.New(rand.NewSource(7))
	return []sample{
		{"empty", nil},
		{"one", []byte{'a'}},
		{"text", textLike(rng, 9000)},
		{"noise", randomBytes(rng, 1500)},
		{"code", codeLike(rng, 24000)},
		{"wav", wavLike(rng, 14000, 2)},
		{"zeros", make([]byte, 5000)},
		{"mixed", join(textLike(rng, 3000), bitmapLike(rng, 9000, 64), randomBytes(rng, 300), codeLike(rng, 9000))},
	}
}

// slowTests adds the golden cases that take long.
var slowTests = true

func (c *goldenCase) isSlow() bool {
	size := 0
	for _, f := range c.files {
		size += len(f.data)
	}
	return size > 1<<20 || c.opts.Format.is29() && c.opts.Level >= 4
}

func goldenCases() []goldenCase {
	rng := rand.New(rand.NewSource(8))
	files := quickFiles()
	var out []goldenCase
	add := func(o Options, files ...sample) { out = append(out, goldenCase{o, files}) }
	for _, solid := range []bool{false, true} {
		for level := DefaultLevel; level <= 5; level++ {
			if level == 0 {
				continue
			}
			for _, f := range []Format{RAR14, RAR15, RAR20, RAR29} {
				add(Options{Format: f, Level: level, Solid: solid}, files...)
			}
		}
		add(Options{Format: RAR30, Level: 3, Solid: solid}, files[2:5]...)
		add(Options{Format: RAR40, Level: 3, Solid: solid}, files[2:5]...)
		add(Options{Format: RAR29, Level: 2, Solid: solid, Search: SearchNone, Dict: 1 << 20}, files...)
		add(Options{Format: RAR20, Level: 3, Solid: solid, Dict: 4 << 20}, files...)
		add(Options{Format: RAR29, Level: 1, Solid: solid, Method: MethodPPMd}, files...)
		add(Options{Format: RAR29, Level: 1, Solid: solid, Method: MethodPPMd, Search: SearchNamed, Filter: delta(2)}, files...)
		for _, f := range []Filter{
			delta(4), filterCalls, filterJumps, {Kind: FilterItanium},
			{Kind: FilterRGB, Width: 192}, {Kind: FilterAudio, Channels: 2},
		} {
			add(Options{Format: RAR29, Level: 1, Solid: solid, Search: SearchNamed, Filter: f}, files[2:]...)
		}
	}
	add(Options{Format: RAR29, Level: 0}, files...)
	// Members that are judged by samples, and one that is searched in pieces.
	noise := randomBytes(rng, 1<<20)
	for _, f := range []Format{RAR14, RAR15, RAR20, RAR29} {
		add(Options{Format: f, Level: 1}, sample{"noise", noise})
	}
	add(Options{Format: RAR20, Level: 1}, sample{"late", join(noise, make([]byte, 70000))})
	add(Options{Format: RAR29, Level: 1}, sample{"pieces", join(make([]byte, 4<<20), codeLike(rng, 300000), wavLike(rng, 100000, 2))})
	// A member that is coded as it is read.
	add(Options{Format: RAR29, Level: 1}, sample{"stream", join(make([]byte, 16<<20), codeLike(rng, 50000))})
	return out
}

func (c *goldenCase) name() string {
	return c.opts.name() + " " + c.files[len(c.files)-1].name
}

// digest gives a sum of what an archive says of its members.
func digest(results []Result, data [][]byte) string {
	h := sha256.New()
	for i, r := range results {
		b := data[i]
		if r.Store {
			b = nil
		}
		_, _ = fmt.Fprintf(h, "%d %t %d ", r.Method, r.Solid, len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// decoder is what the decoders share.
type decoder interface {
	io.Reader
	Reset(r io.Reader, p unpack.Params)
}

// checkUnpacked unpacks the members of an archive.
func checkUnpacked(t testing.TB, f Format, out *packed, files [][]byte) {
	t.Helper()
	var d decoder
	switch f {
	case RAR14, RAR15:
		d = new(unpack.Decoder15)
	case RAR20:
		d = new(unpack.Decoder20)
	default:
		d = new(unpack.Decoder29)
	}
	for i, r := range out.results {
		if r.Store {
			continue
		}
		p := unpack.Params{Size: int64(len(files[i])), Solid: r.Solid}
		if f != RAR14 {
			sum := crc32.ChecksumIEEE(files[i])
			p.Fits = func(crc uint32, _ int64) bool { return crc == sum }
		}
		d.Reset(bytes.NewReader(out.data[i]), p)
		got, err := io.ReadAll(d)
		if err != nil {
			t.Fatalf("member %d: expected no error, got: %v", i, err)
		}
		if !bytes.Equal(got, files[i]) {
			t.Fatalf("member %d: expected the %d bytes of the file, got: %d others", i, len(files[i]), len(got))
		}
	}
}

func contents(files []sample) [][]byte {
	out := make([][]byte, len(files))
	for i, f := range files {
		out[i] = f.data
	}
	return out
}

// readGolden gives the digests by the names of their cases. rars wrote the
// archives that they come from.
func readGolden(t testing.TB) map[string]string {
	t.Helper()
	b, err := os.ReadFile("testdata/golden.txt")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	golden := make(map[string]string)
	for line := range strings.Lines(string(b)) {
		name, sum, _ := strings.Cut(strings.TrimSpace(line), "\t")
		golden[name] = sum
	}
	return golden
}

func TestGolden(t *testing.T) {
	t.Parallel()
	golden := readGolden(t)
	for _, c := range goldenCases() {
		t.Run(c.name(), func(t *testing.T) {
			t.Parallel()
			if !slowTests && c.isSlow() {
				t.Skip("the race detector is on")
			}
			files := contents(c.files)
			for _, n := range []int{1, 3} {
				if n == 1 && !slowTests || n == 3 && slowTests && c.isSlow() {
					continue // The race detector needs only the goroutines.
				}
				c.opts.Gang = gang.New(n)
				_, out, err := packAll(c.opts, files)
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if got := digest(out.results, out.data); got != golden[c.name()] {
					t.Errorf("%d goroutines: expected %q, got: %q", n, golden[c.name()], got)
				}
				checkUnpacked(t, c.opts.Format, out, files)
			}
		})
	}
}

func TestComment(t *testing.T) {
	t.Parallel()
	golden := readGolden(t)
	for _, f := range []Format{RAR14, RAR29} {
		for _, s := range commentTexts() {
			got, err := Comment(f, s.data)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			name := "comment " + formats[f] + " " + s.name
			if got := digest(make([]Result, 1), [][]byte{got}); got != golden[name] {
				t.Errorf("%s: expected %q, got: %q", name, golden[name], got)
			}
		}
	}
	if _, err := Comment(RAR20, nil); !errors.Is(err, ErrOption) {
		t.Errorf("expected %v, got: %v", ErrOption, err)
	}
}

func commentTexts() []sample {
	rng := rand.New(rand.NewSource(9))
	return []sample{
		{"empty", nil}, {"5", []byte("abcde")}, {"300", textLike(rng, 300)},
		{"60000", textLike(rng, 60000)}, {"70000", textLike(rng, 70000)},
	}
}

// TestStream codes small members the way of large ones.
func TestStream(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(10))
	text := textLike(rng, 180000)
	binary := join(codeLike(rng, 60000), wavLike(rng, 60000, 2), text[:60000])
	for _, o := range []Options{
		{Level: 1}, {Level: 3}, {Level: 4, Solid: true},
		{Level: 1, Method: MethodPPMd}, {Level: 1, Method: MethodPPMd, Solid: true},
		{Level: 1, Search: SearchNamed, Filter: delta(4)},
		{Level: 1, Search: SearchNamed, Filter: filterJumps, Method: MethodPPMd},
	} {
		o.Format, o.Dict = RAR29, 64<<10
		t.Run(o.name(), func(t *testing.T) {
			t.Parallel()
			if !slowTests && o.Level > 1 {
				t.Skip("the race detector is on")
			}
			files := [][]byte{text, binary, text[100000:]}
			p, err := New(o, []Member{{Size: 180000}, {Size: 180000}, {Size: 80000}})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			var c *chain
			if o.Solid {
				c = p.newChain(p.models)
			}
			out := newPacked(len(files))
			for i, b := range files {
				done, err := p.stream29(bytes.NewReader(b), int64(len(b)), c, collect(&out.data[i]))
				if err != nil || !done {
					t.Fatalf("expected no error, got: %v", err)
				}
				out.results[i].Solid = o.Solid && i != 0
			}
			checkUnpacked(t, RAR29, out, files)
		})
	}
}

func TestOptions(t *testing.T) {
	t.Parallel()
	for _, o := range []Options{
		{Format: RAR40 + 1}, {Level: 6}, {Level: -2}, {Dict: 100 << 10}, {Dict: 8 << 20},
		{Dict: 128 << 10}, {Method: MethodPPMd}, {Format: RAR20, Search: SearchNone},
	} {
		if _, err := New(o, nil); !errors.Is(err, ErrOption) {
			t.Errorf("%+v: expected %v, got: %v", o, ErrOption, err)
		}
	}
	for _, f := range []Filter{delta(0), delta(33), {Kind: FilterRGB, Width: 4}, {Kind: FilterAudio}, {Kind: 99}} {
		if _, err := New(Options{Format: RAR29, Search: SearchNamed, Filter: f}, nil); !errors.Is(err, ErrFilter) {
			t.Errorf("%+v: expected %v, got: %v", f, ErrFilter, err)
		}
	}
}

// TestSourceEnds has members that are shorter than their size.
func TestSourceEnds(t *testing.T) {
	t.Parallel()
	for f := RAR14; f <= RAR40; f++ {
		for _, size := range []int64{100, 100000, 2 << 20} {
			p, err := New(Options{Format: f, Level: 1}, []Member{{Size: size}})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			open := func(int) (io.ReaderAt, error) { return bytes.NewReader(make([]byte, size-1)), nil }
			if err := p.Pack(open, newPacked(1)); !errors.Is(err, ErrSourceChanged) {
				t.Errorf("%s: expected %v, got: %v", formats[f], ErrSourceChanged, err)
			}
		}
	}
}

// TestSpecialMembers has members that must be stored. A directory does not end
// a solid run, and a symbolic link does.
func TestSpecialMembers(t *testing.T) {
	t.Parallel()
	text := textLike(rand.New(rand.NewSource(11)), 5000)
	members := []Member{{Size: 5000}, {Directory: true}, {Size: 5000}, {Size: 5000, Symlink: true}, {Size: 5000}}
	p, err := New(Options{Format: RAR29, Level: 1, Solid: true}, members)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	out := newPacked(len(members))
	if err := p.Pack(func(int) (io.ReaderAt, error) { return bytes.NewReader(text), nil }, out); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for i, want := range []Result{{Method: 0x31}, {Method: 0x30, Store: true, Solid: true}, {Method: 0x31, Solid: true}, {Method: 0x30, Store: true}, {Method: 0x31}} {
		got := out.results[i]
		got.Packed = 0
		if got != want {
			t.Errorf("member %d: expected %+v, got: %+v", i, want, got)
		}
	}
}

// FuzzPack packs up to three members and unpacks them.
func FuzzPack(f *testing.F) {
	for i, s := range quickFiles() {
		f.Add(uint8(i), uint8(i), uint8(i*37), s.data)
	}
	f.Fuzz(func(t *testing.T, format, level, mode uint8, data []byte) {
		o := Options{Format: Format(format % 6), Level: int(level%7) - 1, Solid: mode&1 != 0}
		if o.Format.is29() {
			o.Method = Method(mode >> 1 % 3)
			o.Search = Search(mode >> 3 % 3)
			o.Filter = Filter{Kind: FilterKind(mode >> 5 % 6), Channels: 1 + len(data)%5, Width: 3 + 3*(len(data)%5)}
		}
		n := len(data)
		files := [][]byte{data[:n/3], data[n/3 : n/2], data[n/2:]}
		_, out, err := packAll(o, files)
		if errors.Is(err, ErrFilter) {
			return
		}
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if o.Solid && o.Format <= RAR15 && (o.Level == DefaultLevel || o.Level == 5) {
			// The fault of rars that stModeExit keeps can break these.
			return
		}
		checkUnpacked(t, o.Format, out, files)
	})
}
