package unpack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/bits"
	"os"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/xo/magic/compress/rar/internal/codec"
)

// record is a packed member of testdata/members.bin.
type record struct {
	version byte // 13 is RAR 1.3.
	flags   byte
	size    int64
	sum     uint32 // The CRC-32, or the checksum of RAR 1.3.
	packed  []byte
}

// The flags of a record.
const (
	flagSolid = 1 << iota
	flagEncrypted
	flagPrograms // The programs that are not standard ones can run.
)

// The result of a member.
const (
	resultOK        = 0
	resultEarly     = 1 // It ended early, and nothing fits.
	resultCorrupt   = 2
	resultTruncated = 3
	resultRefused   = 4
	resultWork      = 5
	resultChecksum  = 6
	resultWrongSize = 7 // It ended early, and fits.
	resultOther     = 9
)

// members gives the chains of solid members of testdata/members.bin.
func members(t testing.TB) [][]record {
	t.Helper()
	b, err := os.ReadFile("testdata/members.bin")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var chains [][]record
	for len(b) > 0 {
		n := 18 + int(binary.LittleEndian.Uint32(b[14:]))
		r := record{
			version: b[0],
			flags:   b[1],
			size:    int64(binary.LittleEndian.Uint64(b[2:])),
			sum:     binary.LittleEndian.Uint32(b[10:]),
			packed:  b[18:n:n],
		}
		if r.flags&flagSolid == 0 {
			chains = append(chains, nil)
		}
		last := &chains[len(chains)-1]
		*last = append(*last, r)
		b = b[n:]
	}
	return chains
}

// random is a small generator, so that the cases do not depend on the one of
// the standard library.
type random uint32

func (r *random) next(n int) int {
	v := uint32(*r)
	v ^= v << 13
	v ^= v >> 17
	v ^= v << 5
	*r = random(v)
	return int(v>>1) % n
}

// damage changes the packed data or the size of a member.
func damage(r *random, m record) record {
	p := bytes.Clone(m.packed)
	if len(p) == 0 {
		return m
	}
	flip := func(most int) {
		p[r.next(min(most, len(p)))] ^= 1 << r.next(8)
	}
	resize := func() {
		switch r.next(4) {
		case 0:
			m.size = UnknownSize
		case 1:
			m.size += int64(1 + r.next(5))
		case 2:
			m.size += int64(r.next(10000))
		default:
			m.size -= min(m.size, int64(1+r.next(300)))
		}
	}
	switch r.next(8) {
	case 0:
		p = p[:r.next(len(p))]
	case 1:
		p = p[:len(p)-1]
	case 2:
		flip(len(p))
	case 3:
		flip(60)
	case 4, 5:
		resize()
	case 6:
		p = append(p, make([]byte, r.next(16))...)
		m.flags ^= flagEncrypted
		resize()
	default:
		m.sum ^= 1
		resize()
	}
	m.packed = p
	return m
}

// cases gives each chain as it is, and then with damage.
func cases(chains [][]record) [][]record {
	var all [][]record //nolint:prealloc // the damage decides the number
	r := random(1)
	for _, chain := range chains {
		all = append(all, chain)
		size := 0
		for _, m := range chain {
			size += int(m.size)
		}
		n := 20
		if size > 1<<20 {
			n = 3
		}
		for range n {
			c := make([]record, len(chain))
			for i, m := range chain {
				if r.next(2) == 0 {
					m = damage(&r, m)
				}
				c[i] = m
			}
			all = append(all, c)
		}
	}
	return all
}

// decoder is what the three decoders share.
type decoder interface {
	io.Reader
	CRC32() uint32
	Written() int64
	EndedEarly() bool
}

// session decodes the members of a chain, as the reader of archives does.
type session struct {
	d15 *Decoder15
	d20 *Decoder20
	d29 *Decoder29
	vm  *VMBudget
}

func newSession() *session {
	return &session{new(Decoder15), new(Decoder20), new(Decoder29), NewVMBudget()}
}

func (s *session) open(m record, src io.Reader) decoder {
	p := Params{
		Size:      m.size,
		Solid:     m.flags&flagSolid != 0,
		Encrypted: m.flags&flagEncrypted != 0,
	}
	if m.version != 13 {
		p.Fits = func(crc uint32, _ int64) bool { return crc == m.sum }
	}
	if m.flags&flagPrograms != 0 {
		p.VM = s.vm
	}
	switch m.version {
	case 13, 15:
		s.d15.Reset(src, p)
		return s.d15
	case 20:
		s.d20.Reset(src, p)
		return s.d20
	}
	s.d29.Reset(src, p)
	return s.d29
}

// summer takes the checksums of what is written to it.
type summer struct {
	n     int64
	crc   uint32
	sum13 uint16
}

func (s *summer) Write(p []byte) (int, error) {
	s.n += int64(len(p))
	s.crc = crc32.Update(s.crc, crc32.IEEETable, p)
	for _, c := range p {
		s.sum13 = bits.RotateLeft16(s.sum13+uint16(c), 1)
	}
	return len(p), nil
}

func (s *session) decode(m record, src io.Reader) (int, summer) {
	d := s.open(m, src)
	var out summer
	_, err := io.Copy(&out, d)
	switch {
	case errors.Is(err, ErrEndedEarly):
		return resultEarly, out
	case errors.Is(err, codec.ErrTruncated):
		return resultTruncated, out
	case errors.Is(err, errVMWork):
		return resultWork, out
	case errors.Is(err, codec.ErrCorrupt):
		return resultCorrupt, out
	case errors.Is(err, ErrVMProgram):
		return resultRefused, out
	case err != nil:
		return resultOther, out
	case m.version == 13 && uint32(out.sum13) != m.sum:
		s.d15.RunOn()
		return resultChecksum, out
	case d.EndedEarly():
		return resultWrongSize, out
	case m.version != 13 && out.crc != m.sum:
		return resultChecksum, out
	}
	return resultOK, out
}

// TestGolden compares members, whole and damaged, with what rars gives.
func TestGolden(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("testdata/golden.txt")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	golden := strings.Fields(string(b))
	for i, chain := range cases(members(t)) {
		s := newSession()
		for j, m := range chain {
			var src io.Reader = bytes.NewReader(m.packed)
			if i%2 == 1 {
				src = iotest.HalfReader(iotest.DataErrReader(src))
			}
			result, out := s.decode(m, src)
			got := fmt.Sprintf("%d,%d,%08x", result, out.n, out.crc)
			if len(golden) == 0 {
				t.Fatalf("expected a line for case %d, got: none", i)
			}
			if got != golden[0] {
				t.Errorf("case %d, member %d of RAR %d: expected %s, got: %s", i, j, m.version, golden[0], got)
			}
			golden = golden[1:]
		}
	}
	if len(golden) != 0 {
		t.Errorf("expected no more cases, got: %d", len(golden))
	}
}

// TestSmallReads makes sure that the size of the reads changes nothing.
func TestSmallReads(t *testing.T) {
	t.Parallel()
	for i, chain := range members(t) {
		whole, small := newSession(), newSession()
		for j, m := range chain {
			if m.size > 1<<20 {
				continue
			}
			exp := whole.open(m, bytes.NewReader(m.packed))
			_, expErr := io.Copy(io.Discard, exp)
			got := small.open(m, iotest.OneByteReader(bytes.NewReader(m.packed)))
			_, err := io.Copy(io.Discard, iotest.OneByteReader(got))
			if !errors.Is(err, expErr) && (err == nil || expErr == nil || err.Error() != expErr.Error()) {
				t.Errorf("chain %d, member %d: expected %v, got: %v", i, j, expErr, err)
			}
			if got.Written() != exp.Written() || got.CRC32() != exp.CRC32() {
				t.Errorf("chain %d, member %d: expected %d bytes and %#08x, got: %d and %#08x",
					i, j, exp.Written(), exp.CRC32(), got.Written(), got.CRC32())
			}
		}
	}
}

// TestReaderError makes sure that the error of the source passes through.
func TestReaderError(t *testing.T) {
	t.Parallel()
	fault := errors.New("a fault of the source")
	for i, chain := range members(t) {
		m := chain[0]
		if len(m.packed) < 100 {
			continue
		}
		src := io.MultiReader(bytes.NewReader(m.packed[:50]), iotest.ErrReader(fault))
		if _, err := io.Copy(io.Discard, newSession().open(m, src)); !errors.Is(err, fault) {
			t.Errorf("chain %d: expected %v, got: %v", i, fault, err)
		}
	}
}

// TestErrorStays makes sure that a decoder repeats its last error.
func TestErrorStays(t *testing.T) {
	t.Parallel()
	for i, chain := range members(t) {
		m := chain[0]
		m.packed = m.packed[:len(m.packed)/2]
		d := newSession().open(m, bytes.NewReader(m.packed))
		_, first := io.Copy(io.Discard, d)
		if first == nil {
			first = io.EOF
		}
		if n, err := d.Read(make([]byte, 9)); n != 0 || !errors.Is(err, first) {
			t.Errorf("chain %d: expected 0 bytes and %v, got: %d and %v", i, first, n, err)
		}
	}
}

// TestDeclaredSizeCostsNothing makes sure that a small member that declares a
// huge size costs only a chunk of output.
func TestDeclaredSizeCostsNothing(t *testing.T) {
	for _, version := range []byte{15, 20, 29} {
		m := record{version: version, size: 1 << 50, packed: []byte("hostile")}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		s := newSession()
		s.decode(m, bytes.NewReader(m.packed))
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
			t.Errorf("RAR %d: expected at most 8 MiB, got: %d bytes", version, got)
		}
	}
}

// endless is a program that jumps to itself: jmp 0.
func endless() []byte {
	// The first bit tells that there are no static data. Then come the operation
	// 8 as 1 00000, and the constant 256 as 00 10 and 16 bits.
	const code = 0b0_100000_0010_0000000100000000_00000
	b := []byte{0, code >> 24 & 0xff, code >> 16 & 0xff, code >> 8 & 0xff, code & 0xff}
	b[0] = b[1] ^ b[2] ^ b[3] ^ b[4]
	return b
}

func TestVMLimits(t *testing.T) {
	t.Parallel()
	p, err := parseProgram(endless())
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if got := p.code[0]; got.op != opJmp || got.a.kind != immediate || got.a.value != 0 {
		t.Fatalf("expected a jump to 0, got: %+v", got)
	}
	// Each run costs all that it may use. The floors are spent after four of
	// them, and then the bytes that a run filters pay for it.
	budget := NewVMBudget()
	for i := range 8 {
		exp := 100 * vmWorkPerByte
		if i < vmArchiveFloor/vmMemberFloor {
			exp += vmMemberFloor
		}
		member := vmWork{granted: vmMemberFloor}
		limit := budget.take(&member, 100)
		if limit != exp {
			t.Fatalf("expected a limit of %d, got: %d", exp, limit)
		}
		used, err := new(machine).run(p, make([]byte, 100), [7]uint32{}, nil, 0, 0, limit)
		if !errors.Is(err, errVMLimit) || used != limit {
			t.Fatalf("expected %v after %d, got: %v after %d", errVMLimit, limit, err, used)
		}
		budget.spend(&member, limit, used)
	}
}

func TestParseProgramErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		code []byte
		exp  error
	}{
		{"checksum", []byte{1, 2}, errVMChecksum},
		{"no bits", []byte{0}, codec.ErrTruncated},
		{"cut static data", []byte{0x90, 0x90, 0}, codec.ErrTruncated},
	}
	for _, tt := range tests {
		if _, err := parseProgram(tt.code); !errors.Is(err, tt.exp) {
			t.Errorf("%s: expected %v, got: %v", tt.name, tt.exp, err)
		}
	}
}

func TestHuffman(t *testing.T) {
	t.Parallel()
	var h huffman
	if err := h.set([]byte{1, 1, 1}); !errors.Is(err, errOversubscribed) {
		t.Errorf("expected %v, got: %v", errOversubscribed, err)
	}
	var b bitReader
	b.setBytes([]byte{0xff, 0xff})
	if _, err := h.decode(&b); !errors.Is(err, errEmptyTable) {
		t.Errorf("expected %v, got: %v", errEmptyTable, err)
	}
	// 0, 10, and a code of 15 bits: 110000000000000.
	if err := h.set([]byte{15, 2, 1}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	b.setBytes([]byte{0b01011000, 0, 0b00001111, 0xff, 0xff})
	for _, exp := range []int{2, 1, 0} {
		if got, err := h.decode(&b); err != nil || got != exp {
			t.Errorf("expected %d, got: %d and %v", exp, got, err)
		}
	}
	b.pos = 24
	if _, err := h.decode(&b); !errors.Is(err, errBadCode) {
		t.Errorf("expected %v, got: %v", errBadCode, err)
	}
	b.pos = 30
	if _, err := h.decode(&b); !errors.Is(err, codec.ErrTruncated) {
		t.Errorf("expected %v, got: %v", codec.ErrTruncated, err)
	}
}

// limited makes a fuzz input cheap.
type limited struct{ left int64 }

func (l *limited) Write(p []byte) (int, error) {
	if l.left -= int64(len(p)); l.left < 0 {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

// fuzzMembers decodes the packed data twice, as a solid chain.
func fuzzMembers(f *testing.F, versions ...byte) {
	for _, chain := range members(f) {
		for _, m := range chain {
			if bytes.IndexByte(versions, m.version) >= 0 && len(m.packed) < 6000 {
				f.Add(m.packed, uint32(m.size), m.flags, m.sum)
			}
		}
	}
	f.Fuzz(func(t *testing.T, packed []byte, size uint32, flags byte, sum uint32) {
		s := newSession()
		m := record{version: versions[len(versions)-1], flags: flags, size: int64(size), sum: sum, packed: packed}
		if size == math.MaxUint32 {
			m.size = UnknownSize
		}
		for range 2 {
			d := s.open(m, bytes.NewReader(packed))
			_, err := io.Copy(&limited{4 << 20}, d)
			if errors.Is(err, io.ErrShortWrite) {
				return
			}
			if err != nil && !errors.Is(err, codec.ErrCorrupt) && !errors.Is(err, ErrVMProgram) {
				t.Errorf("expected %v, got: %v", codec.ErrCorrupt, err)
			}
			if m.version < 29 && d.Written() > m.size {
				t.Errorf("expected at most %d bytes, got: %d", m.size, d.Written())
			}
			m.flags |= flagSolid
		}
	})
}

func FuzzDecoder15(f *testing.F) { fuzzMembers(f, 13, 15) }

func FuzzDecoder20(f *testing.F) { fuzzMembers(f, 20) }

func FuzzDecoder29(f *testing.F) { fuzzMembers(f, 29) }
