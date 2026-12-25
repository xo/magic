package recovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc64"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The program rars made every golden value here, and the archives in testdata.

func sample(n int, seed uint64) []byte {
	rng := rand.New(rand.NewPCG(seed, 74))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func volume(b []byte) Volume { return Volume{R: bytes.NewReader(b), Size: int64(len(b))} }

func record5(t testing.TB, data []byte, percent int, o EncodeOptions) []byte {
	t.Helper()
	p, err := PlanRecord(int64(len(data)), percent)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var b bytes.Buffer
	w, err := EncodeRecord(&b, bytes.NewReader(data), int64(len(data)), p, o)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if w.Size != int64(b.Len()) {
		t.Fatalf("expected a size of %d, got: %d", b.Len(), w.Size)
	}
	return b.Bytes()
}

func TestEncodeRecordMatchesRars(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		size, percent, length int
		digest                string
	}{
		{0, 1, 80, "c1f32014c5055ee8"},
		{1, 100, 82, "145a65ab5063ef3e"},
		{1025, 5, 602, "752d82770a21004b"},
		{5000, 50, 2224, "a6a8329a4f1f367a"},
		{204799, 1, 5392, "cec6f1b621779f70"},
		{204800, 3, 16176, "e8ce788fb3914524"},
		{300001, 10, 63480, "de099328b7a52f19"},
		{300001, 100, 634800, "7e96c519bca1c015"},
	} {
		data := sample(test.size, 1)
		got := record5(t, data, test.percent, EncodeOptions{})
		if len(got) != test.length || digest(got) != test.digest {
			t.Errorf("%d at %d%%: expected %d bytes %s, got: %d bytes %s",
				test.size, test.percent, test.length, test.digest, len(got), digest(got))
		}
		scratch := record5(t, data, test.percent, EncodeOptions{Memory: 1, Scratch: new(Memory)})
		if !bytes.Equal(scratch, got) {
			t.Errorf("%d at %d%%: expected the same record from scratch storage", test.size, test.percent)
		}
	}
}

func TestPlanRecordLimits(t *testing.T) {
	t.Parallel()
	for _, percent := range []int{-1, 1001, 1 << 30} {
		if _, err := PlanRecord(1000, percent); !errors.Is(err, ErrPercent) {
			t.Errorf("%d%%: expected %v, got: %v", percent, ErrPercent, err)
		}
	}
	const most = 858_993_124_400
	p, err := PlanRecord(most, 1)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err := p.PayloadSize(); err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
	if p, err = PlanRecord(most+1, 1); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err := p.PayloadSize(); !errors.Is(err, ErrPlan) {
		t.Errorf("expected %v, got: %v", ErrPlan, err)
	}
}

func TestEncodeRecordErrors(t *testing.T) {
	t.Parallel()
	p, err := PlanRecord(100, 10)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	broken := errors.New("broken")
	for _, test := range []struct {
		name string
		size int64
		plan func(*Plan)
		body io.ReaderAt
		o    EncodeOptions
		want error
	}{
		{"too long", 101, func(*Plan) {}, nil, EncodeOptions{}, ErrPrefix},
		{"no recovery", 100, func(p *Plan) { p.RecoveryShards = 0 }, nil, EncodeOptions{}, ErrShards},
		{"odd shard", 100, func(p *Plan) { p.GroupSize++; p.ShardSize++ }, nil, EncodeOptions{}, ErrShardSize},
		{"no scratch", 100, func(*Plan) {}, nil, EncodeOptions{Memory: 1}, ErrScratch},
		{"bad read", 100, func(*Plan) {}, errorAt{broken}, EncodeOptions{}, broken},
		{"short read", 100, func(*Plan) {}, bytes.NewReader(nil), EncodeOptions{}, io.ErrUnexpectedEOF},
	} {
		plan := p
		test.plan(&plan)
		if _, err := EncodeRecord(io.Discard, test.body, test.size, plan, test.o); !errors.Is(err, test.want) {
			t.Errorf("%s: expected %v, got: %v", test.name, test.want, err)
		}
	}
}

type errorAt struct{ err error }

func (e errorAt) ReadAt([]byte, int64) (int, error) { return 0, e.err }

// repair5 repairs the protected bytes with the first record that is there, and
// writes the record again.
func repair5(b []byte, base int64) (*Record, *Shards, []byte, error) {
	r := bytes.NewReader(b)
	size := int64(len(b))
	records, err := FindRecords(r, 0, size)
	if err != nil || len(records) == 0 {
		return nil, nil, nil, err
	}
	rec := records[0]
	s, err := rec.Locate(r, size, base)
	if err != nil {
		return rec, nil, nil, err
	}
	if err := s.Solve(inMemory); err != nil {
		return rec, s, nil, err
	}
	out := make([]byte, s.Size) //nolint:prealloc // the size of the record comes later
	if err := readAt(s, out, 0); err != nil && s.Size > 0 {
		return rec, s, nil, err
	}
	var record bytes.Buffer
	if rec.CanRewrite(size) {
		if err := rec.Rewrite(&record, bytes.NewReader(append(out[:s.Size:s.Size], 'g')), EncodeOptions{Memory: 1 << 30}); err != nil {
			return rec, s, nil, err
		}
	}
	return rec, s, append(out, record.Bytes()...), nil
}

func inMemory(int64) (Storage, error) { return new(Memory), nil }

func TestRepairShards(t *testing.T) {
	t.Parallel()
	// Above 100 percent, rars has no record to compare with, so the repair of
	// everything stands for it.
	for _, percent := range []int{5, 100, 101, 250, 1000} {
		for _, size := range []int{1, 1023, 5000, 40001} {
			data := sample(size, 2)
			record := record5(t, data, percent, EncodeOptions{})
			tail := make([]byte, 40)
			whole := bytes.Join([][]byte{data, []byte("gap"), record, tail}, nil)
			p, err := PlanRecord(int64(size), percent)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}

			damaged := bytes.Clone(whole)
			lost := min(p.DataShards, p.RecoveryShards)
			for i := range min(lost*p.GroupSize, int64(size)) {
				damaged[i] ^= 0xff
			}
			// One chunk more than the damage needs is lost as well.
			if p.RecoveryShards > lost {
				damaged[int64(size)+3+0x50] ^= 1
			}
			rec, s, got, err := repair5(damaged, 0)
			if err != nil {
				t.Fatalf("%d at %d%%: expected no error, got: %v", size, percent, err)
			}
			if !bytes.Equal(got, append(bytes.Clone(data), record...)) {
				t.Errorf("%d at %d%%: expected the archive before the damage", size, percent)
			}
			if s.Solved != lost || s.Missing() != 0 || rec.InPlace(int64(len(whole))) != (p.RecoveryShards == lost) {
				t.Errorf("%d at %d%%: expected %d shards that were solved, got: %+v", size, percent, lost, s.Pieces)
			}
		}
	}
}

func TestMovedShards(t *testing.T) {
	t.Parallel()
	data := sample(50001, 9)
	whole := bytes.Join([][]byte{data, []byte("gap"), record5(t, data, 10, EncodeOptions{})}, nil)
	for _, test := range []struct {
		name          string
		at, out, in   int
		missing, want int64
	}{
		{"bytes went missing", 7000, 1000, 0, 0, 1},
		{"one byte went missing", 0, 1, 0, 0, 1},
		{"bytes came in", 30000, 0, 77, 0, 1},
		{"bytes came first", 0, 0, 70000, 0, 0},
		{"too many went missing", 7000, 9000, 0, 9, 0},
	} {
		b := bytes.Join([][]byte{whole[:test.at], make([]byte, test.in), whole[test.at+test.out:]}, nil)
		_, s, got, err := repair5(b, 0)
		if test.missing > 0 {
			if !errors.Is(err, ErrDamage) || s.Missing() < test.missing {
				t.Errorf("%s: expected %v and %d missing shards, got: %v and %d", test.name, ErrDamage, test.missing, err, s.Missing())
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", test.name, err)
			continue
		}
		if !bytes.HasPrefix(got, data) || s.Solved > 2 || s.Solved < test.want {
			t.Errorf("%s: expected the data before the damage, got: %+v", test.name, s.Pieces)
		}
	}
}

// TestOddRecord holds that the last shard can take in the byte after the
// protected ones. The rar of RARLAB makes such records for a tiny archive.
func TestOddRecord(t *testing.T) {
	t.Parallel()
	data := []byte("an odd number of bytes!g")
	p, err := PlanRecord(int64(len(data)-1), 200)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var record bytes.Buffer
	mark := uint64(0x0123456789abcdef) // Any value, as in the archives of rar.
	if _, err := encodeRecord(&record, bytes.NewReader(data), int64(len(data)-1), int64(len(data)), p, &mark, EncodeOptions{}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	b := append(bytes.Clone(data), record.Bytes()...)
	b[3] ^= 1
	b[len(b)-1] ^= 1 // The last of two chunks, so that it is made again.
	_, s, got, err := repair5(b, 0)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if want := append(bytes.Clone(data[:len(data)-1]), record.Bytes()...); !bytes.Equal(got, want) || s.Solved != 1 {
		t.Errorf("expected the archive before the damage, got: %+v", s.Pieces)
	}
}

func TestTooMuchDamage(t *testing.T) {
	t.Parallel()
	data := sample(5000, 3)
	b := append(bytes.Clone(data), record5(t, data, 20, EncodeOptions{})...)
	b[0]++
	b[2000]++
	if _, s, _, err := repair5(b, 0); !errors.Is(err, ErrDamage) || s.Missing() != 2 {
		t.Errorf("expected %v and 2 missing shards, got: %v", ErrDamage, err)
	}
	if records, err := FindRecords(bytes.NewReader(data), 0, int64(len(data))); err != nil || len(records) != 0 {
		t.Errorf("expected no record and no error, got: %d and %v", len(records), err)
	}
}

func TestRecordOfRars(t *testing.T) {
	t.Parallel()
	whole := testFile(t, "rar50.rar")
	records, err := FindRecords(bytes.NewReader(whole), 0, int64(len(whole)))
	if err != nil || len(records) != 1 {
		t.Fatalf("expected one record, got: %d and %v", len(records), err)
	}
	rec := records[0]
	if got := record5(t, whole[:rec.Protected], 50, EncodeOptions{}); !bytes.Equal(got, whole[rec.Start:rec.End]) {
		t.Errorf("expected the record of rars, got: %d other bytes", len(got))
	}
	cut := whole[:rec.End-10]
	records, err = FindRecords(bytes.NewReader(cut), 0, int64(len(cut)))
	if err != nil || len(records) != 1 {
		t.Fatalf("expected one record, got: %d and %v", len(records), err)
	}
	var out bytes.Buffer
	if err := records[0].Rewrite(&out, bytes.NewReader(cut), EncodeOptions{}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if records[0].End != rec.End || records[0].InPlace(int64(len(cut))) || !bytes.Equal(out.Bytes(), whole[rec.Start:rec.End]) {
		t.Errorf("expected the whole record from %d to %d, got: %d to %d", rec.Start, rec.End, records[0].Start, records[0].End)
	}
}

func testFile(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return b
}

// TestNestedChunks holds that made-up chunks inside each other do not take
// quadratic time, and that a good chunk after them is found.
func TestNestedChunks(t *testing.T) {
	t.Parallel()
	const step = 0x60
	b := make([]byte, 1<<20)
	le := binary.LittleEndian
	for at := 0; at < len(b)-step; at += step {
		size := len(b) - at
		h := b[at:]
		copy(h, "{RB}")
		le.PutUint32(h[0x0c:], uint32(size))
		le.PutUint32(h[0x10:], chunkHeader+8)
		h[0x14], h[0x15] = 1, 1
		le.PutUint64(h[0x2a:], uint64(size-chunkHeader-8))
		le.PutUint64(h[0x32:], uint64(size))
		h[0x3a], h[0x3c] = 1, 1
	}
	record := record5(t, []byte("protected"), 1, EncodeOptions{})
	b = append(b[:len(b)-len(record)], record...)
	s := &chunkScanner{r: bytes.NewReader(b), from: 1, to: int64(len(b)), buf: make([]byte, bufferSize)}
	s.spent = 3 * s.to
	c, err := s.chunkAt(int64(len(b) - len(record)))
	if err != nil || c == nil {
		t.Errorf("expected a chunk, got: %v and %v", c, err)
	}
	rng := rand.New(rand.NewPCG(1, 74))
	for range 100 {
		start := 1 + rng.IntN(len(b)-1)
		end := start + rng.IntN(len(b)-start)
		if ok, err := s.checksum(int64(start), int64(end), crc64.Checksum(b[start:end], ecma)); err != nil || !ok {
			t.Errorf("%d to %d: expected a good checksum, got: %t and %v", start, end, ok, err)
		}
	}
	chunks, err := findChunks(bytes.NewReader(b), 0, int64(len(b)))
	if err != nil || len(chunks) != 1 {
		t.Errorf("expected one chunk, got: %d and %v", len(chunks), err)
	}
}

func TestEncodeRecord3MatchesRars(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		size, percent int
		header        string
		digest        string
		crc           uint32
	}{
		{1, 1, "64d87800c01a00020200001401000100000050726f7465637421", "cb12f7bb9b9fdd8d", 0xd06dc2a5},
		{512, 100, "64d87800c01a00020200001401000100000050726f7465637421", "1ac0207928e0c0b6", 0xe2c48115},
		{5000, 3, "2dd57800c01a00140400001402000a00000050726f7465637421", "080460fbbe4c29b6", 0x4ee79913},
		{70001, 10, "033c7800c01a00121f0000140f008900000050726f7465637421", "bf09208ec07fe68e", 0x7fa26af7},
		{300001, 5, "71aa7800c01a00943e0000141d004a02000050726f7465637421", "ee4e217baf3bb1c5", 0x00f9803e},
		{300001, 100, "ce8c7800c01a00949604001449024a02000050726f7465637421", "1b80ee1ea84c6bf5", 0x8d72baa9},
	} {
		data := sample(test.size, 1)
		parity := ParitySectors(int64(test.size), test.percent)
		header, err := ProtectHeader(int64(test.size), parity)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got := hex.EncodeToString(header); got != test.header {
			t.Errorf("%d at %d%%: expected %s, got: %s", test.size, test.percent, test.header, got)
		}
		for _, memory := range []int64{0, 1, 3000} {
			var b bytes.Buffer
			w, err := EncodeRecord3(&b, bytes.NewReader(data), int64(test.size), parity, EncodeOptions{Memory: memory})
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if got := digest(b.Bytes()); got != test.digest || w.ServiceCRC32 != test.crc {
				t.Errorf("%d at %d%%: expected %s and %#x, got: %s and %#x",
					test.size, test.percent, test.digest, test.crc, got, w.ServiceCRC32)
			}
		}
		if got := PercentOf(int64(test.size), parity); ParitySectors(int64(test.size), got) != parity {
			t.Errorf("%d at %d%%: expected a percentage with %d sectors, got: %d", test.size, test.percent, parity, got)
		}
	}
	if _, err := EncodeRecord3(io.Discard, bytes.NewReader(nil), 0, 1, EncodeOptions{}); !errors.Is(err, ErrRecord) {
		t.Errorf("expected %v, got: %v", ErrRecord, err)
	}
	if _, err := ProtectHeader(1<<40, 5); !errors.Is(err, ErrRecordSize) {
		t.Errorf("expected %v, got: %v", ErrRecordSize, err)
	}
}

// sectorRecord finds the record of an archive by its mark.
func sectorRecord(t testing.TB, b []byte) *SectorRecord {
	t.Helper()
	le := binary.LittleEndian
	var rec *SectorRecord
	var err error
	var data int
	if at := bytes.LastIndex(b, []byte(protectMark)) - 18; at >= 0 {
		data = at + protectHeadSize
		rec, err = ParseProtect(b[at:], int64(at), int64(le.Uint32(b[at+7:])))
	} else {
		at := bytes.LastIndex(b, []byte("RR"+serviceMark)) - 32
		data = at + int(le.Uint16(b[at+5:]))
		rec, err = ParseService(b[at+34:], int64(at), int64(le.Uint32(b[at+7:])))
	}
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	rec.Data = volume(b[data:][:RecordSize3(rec.Sectors*Sector, rec.Parity)])
	return rec
}

func TestRepairSectors(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"rar20.rar", "rar29.rar"} {
		whole := testFile(t, name)
		rec := sectorRecord(t, whole)
		repair := func(b []byte) *Sectors {
			s, err := rec.Locate(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatalf("%s: expected no error, got: %v", name, err)
			}
			if err := s.Solve(inMemory); err != nil {
				t.Fatalf("%s: expected no error, got: %v", name, err)
			}
			return s
		}
		same := func(s *Sectors) bool {
			got := make([]byte, s.Size)
			return readAt(s, got, 0) == nil && bytes.Equal(got, whole[:s.Size])
		}
		if s := repair(whole); s.Damaged != 0 || !same(s) {
			t.Errorf("%s: expected no damage, got: %+v", name, s.Pieces)
		}
		b := bytes.Clone(whole)
		for i := range min(rec.Parity*Sector, rec.Header) {
			b[i] ^= 0xa5
		}
		if s := repair(b); s.Missing() != 0 || s.Solved == 0 || !same(s) {
			t.Errorf("%s: expected the archive before the damage, got: %+v", name, s.Pieces)
		}
		for i := int64(0); i < rec.Header; i += Sector {
			b[i] ^= 0xff
		}
		if s := repair(b); s.Missing() == 0 {
			t.Errorf("%s: expected damage that stays, got: %+v", name, s.Pieces)
		}
	}
}

// TestSplitSectors holds that two sectors with one parity sector are repaired if
// the damage of one ends before that of the other starts.
func TestSplitSectors(t *testing.T) {
	t.Parallel()
	const size = 9000
	data := sample(size, 12)
	var record bytes.Buffer
	if _, err := EncodeRecord3(&record, bytes.NewReader(data), size, 5, EncodeOptions{}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, test := range []struct {
		name          string
		first, second [2]int // The damage of sectors 2 and 7.
		missing       int64
	}{
		{"first before second", [2]int{10, 110}, [2]int{216, 296}, 0},
		{"second before first", [2]int{300, 512}, [2]int{0, 290}, 0},
		{"no gap", [2]int{10, 20}, [2]int{20, 30}, 2},
		{"overlap", [2]int{10, 110}, [2]int{50, 300}, 2},
	} {
		b := bytes.Clone(data)
		for i := test.first[0]; i < test.first[1]; i++ {
			b[2*Sector+i] ^= byte(i) | 1
		}
		for i := test.second[0]; i < test.second[1]; i++ {
			b[7*Sector+i] ^= byte(i) | 2
		}
		rec := &SectorRecord{Header: size, Sectors: sectorsOf(size), Parity: 5, Data: volume(record.Bytes())}
		s, err := rec.Locate(bytes.NewReader(b), size)
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if err := s.Solve(inMemory); err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if got := s.Missing(); got != test.missing {
			t.Errorf("%s: expected %d missing sectors, got: %d", test.name, test.missing, got)
			continue
		}
		got := make([]byte, size)
		if err := readAt(s, got, 0); err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if bytes.Equal(got, data) != (test.missing == 0) {
			t.Errorf("%s: expected the data before the damage only after a repair", test.name)
		}
	}
}

func TestMovedSectors(t *testing.T) {
	t.Parallel()
	const size = 50001
	data := sample(size, 9)
	parity := ParitySectors(size, 10)
	var record bytes.Buffer
	if _, err := EncodeRecord3(&record, bytes.NewReader(data), size, parity, EncodeOptions{}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, test := range []struct {
		name        string
		at, out, in int
		missing     bool
	}{
		{"bytes went missing", 7000, 1000, 0, false},
		{"one byte went missing", 0, 1, 0, false},
		{"bytes came in", 30000, 0, 77, false},
		{"bytes came first", 0, 0, 70000, false},
		{"the end went missing", size - 100, 100, 0, false},
		{"too many went missing", 7000, 9000, 0, true},
	} {
		b := bytes.Join([][]byte{data[:test.at], make([]byte, test.in), data[test.at+test.out:]}, nil)
		rec := &SectorRecord{Header: int64(len(b)), Sectors: sectorsOf(size), Parity: parity, Data: volume(record.Bytes())}
		b = append(b, "the header of the record"...)
		s, err := rec.Locate(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if err := s.Solve(inMemory); err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if missing := s.Missing() != 0; missing != test.missing {
			t.Errorf("%s: expected missing sectors to be %t, got: %+v", test.name, test.missing, s.Pieces)
			continue
		}
		got := make([]byte, s.Size)
		if err := readAt(s, got, 0); err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if test.missing {
			got = append(got[:7000], got[16500:]...)
			data := append(data[:7000:7000], data[16500:]...)
			if !bytes.Equal(got, data) {
				t.Errorf("%s: expected the rest of the data", test.name)
			}
			continue
		}
		if !bytes.Equal(got, data) {
			t.Errorf("%s: expected the data before the damage, got: %+v", test.name, s.Pieces)
		}
	}
}

// TestTagByChance holds that a sector that moved is found although the bytes at its
// old place have its tag by chance.
func TestTagByChance(t *testing.T) {
	t.Parallel()
	const size, gone, sector = 40 * Sector, 100, 20
	data := sample(size, 31)
	// After the first bytes go missing, the old place of the sector holds the
	// start of the next one too. Change that until the tags are the same.
	place := data[sector*Sector+gone:][:Sector]
	free := data[(sector+1)*Sector:][:3]
	want := tagOf(data[sector*Sector:][:Sector])
	for n := uint32(0); tagOf(place) != want; n++ {
		if n == 1<<24 {
			t.Fatal("expected the same tag, got: none")
		}
		free[0], free[1], free[2] = byte(n), byte(n>>8), byte(n>>16)
	}
	var record bytes.Buffer
	if _, err := EncodeRecord3(&record, bytes.NewReader(data), size, 5, EncodeOptions{}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	b := slices.Delete(bytes.Clone(data), 1000, 1000+gone)
	rec := &SectorRecord{Header: int64(len(b)), Sectors: sectorsOf(size), Parity: 5, Data: volume(record.Bytes())}
	s, err := rec.Locate(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := s.Solve(inMemory); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	got := make([]byte, s.Size)
	if err := readAt(s, got, 0); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if s.Missing() != 0 || !bytes.Equal(got, data) {
		t.Errorf("expected the data before the damage, got: %+v", s.Pieces)
	}
}

// TestMovedAndDamagedSectors takes bytes away from one sector, or adds some, and
// damages another sector with the same parity sector, or that one itself.
func TestMovedAndDamagedSectors(t *testing.T) {
	t.Parallel()
	const (
		size   = 40*Sector + 300
		parity = 5
	)
	data := sample(size, 21)
	var record bytes.Buffer
	if _, err := EncodeRecord3(&record, bytes.NewReader(data), size, parity, EncodeOptions{}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, test := range []struct {
		name        string
		at, out, in int
		damage      int // Where 8 bytes of the data are damaged.
		record      int // Where 8 bytes of a parity sector are damaged, if not 0.
		missing     int64
	}{
		{name: "damage before the cut", at: 12*Sector + 200, out: 50, damage: 22*Sector + 90},
		{name: "damage after the cut", at: 12*Sector + 200, out: 50, damage: 22*Sector + 400},
		{name: "damage in an earlier sector", at: 22*Sector + 200, out: 50, damage: 2*Sector + 300},
		{name: "damage in what is missing", at: 12*Sector + 200, out: 50, damage: 22*Sector + 210, missing: 2},
		{name: "bytes came in", at: 12*Sector + 200, in: 90, damage: 22*Sector + 90},
		{name: "damaged parity", at: 12*Sector + 200, out: 50, record: 2*Sector + 400},
		{name: "damaged parity and bytes that came in", at: 12*Sector + 200, in: 50, record: 2*Sector + 100},
		{name: "two sectors at the end", at: 38*Sector + 100, out: 60, damage: 28*Sector + 300},
		{name: "one sector at the end", at: 39*Sector + 100, out: 60, damage: 29*Sector + 300},
		{name: "one sector at the end and bytes that came in", at: 39*Sector + 100, in: 600, damage: 29*Sector + 300},
		{name: "damaged parity at the end", at: 38*Sector + 100, out: 60, record: 3*Sector + 300},
	} {
		b, rec := bytes.Clone(data), bytes.Clone(record.Bytes())
		for i := range 8 {
			if test.record != 0 {
				rec[sectorsOf(size)*tagSize+int64(test.record+i)] ^= 0x55
			} else {
				b[test.damage+i] ^= 0x55
			}
		}
		b = bytes.Join([][]byte{b[:test.at], sample(test.in, 3), b[test.at+test.out:]}, nil)
		r := &SectorRecord{Header: int64(len(b)), Sectors: sectorsOf(size), Parity: parity, Data: volume(rec)}
		b = append(b, sample(2000, 4)...)
		s, err := r.Locate(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if err := s.Solve(inMemory); err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if s.Missing() != test.missing {
			t.Errorf("%s: expected %d missing sectors, got: %+v", test.name, test.missing, s.Pieces)
			continue
		}
		got := make([]byte, s.Size)
		if err := readAt(s, got, 0); err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		if test.missing == 0 && !bytes.Equal(got, data) {
			t.Errorf("%s: expected the data before the damage, got: %+v", test.name, s.Pieces)
		}
	}
}

func TestSectorRecordErrors(t *testing.T) {
	t.Parallel()
	header, err := ProtectHeader(5000, 3)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	extra, err := ServiceExtra(5000, 3)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	good := RecordSize3(5000, 3)
	bad := bytes.Clone(header)
	bad[20]++
	huge := bytes.Clone(extra)
	huge[18], huge[19] = 0xff, 0xff
	for _, test := range []struct {
		name  string
		parse func() (*SectorRecord, error)
	}{
		{"a wrong size", func() (*SectorRecord, error) { return ParseProtect(header, 0, good+1) }},
		{"a wrong mark", func() (*SectorRecord, error) { return ParseProtect(bad, 0, good) }},
		{"a short header", func() (*SectorRecord, error) { return ParseProtect(header[:20], 0, good) }},
		{"a wrong size of RAR 3", func() (*SectorRecord, error) { return ParseService(extra, 0, good-1) }},
		{"a short field", func() (*SectorRecord, error) { return ParseService(extra[:19], 0, good) }},
		{"too many sectors", func() (*SectorRecord, error) { return ParseService(huge, 0, good) }},
	} {
		if _, err := test.parse(); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: expected %v, got: %v", test.name, ErrRecord, err)
		}
	}
	rec, err := ParseService(extra, 5000, good)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	rec.Data = volume(make([]byte, 5))
	if _, err := rec.Locate(bytes.NewReader(make([]byte, 5000)), 5000); !errors.Is(err, ErrRecord) {
		t.Errorf("expected %v, got: %v", ErrRecord, err)
	}
}

func testVolumes() [][]byte {
	return [][]byte{sample(1000, 1), sample(1000, 2), sample(1000, 3), sample(601, 4)}
}

func asVolumes(volumes [][]byte) []Volume {
	out := make([]Volume, len(volumes))
	for i, b := range volumes {
		if b != nil {
			out[i] = volume(b)
		}
	}
	return out
}

type storages map[int]*Memory

func (s storages) create(i int, _ int64) (Storage, error) {
	s[i] = new(Memory)
	return s[i], nil
}

func TestRev5(t *testing.T) {
	t.Parallel()
	volumes := testVolumes()
	files := []*Memory{{}, {}, {}}
	if err := EncodeRev5(asVolumes(volumes), []io.WriterAt{files[0], files[1], files[2]}); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	revs := make([]*Rev5, len(files))
	var parity []byte
	for i, f := range files {
		var err error
		if revs[i], err = ParseRev5(f, int64(len(f.Bytes()))); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if revs[i].Index != i || revs[i].Count != 3 {
			t.Errorf("expected volume %d of 3, got: %d of %d", i, revs[i].Index, revs[i].Count)
		}
		parity = append(parity, f.Bytes()[len(f.Bytes())-1000:]...)
	}
	if got, want := digest(parity), "0817a7d1f8fe3548"; got != want {
		t.Errorf("expected %s, got: %s", want, got)
	}
	if got := revs[0].Place(0, revs[0].Volumes[2]); got != 2 {
		t.Errorf("expected volume 2, got: %d", got)
	}

	broken := testVolumes()
	broken[1][5]++
	broken[3] = nil
	made := storages{}
	states, err := RepairRev5(asVolumes(broken), revs[1:], made.create)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for i, state := range states {
		if want := i == 1 || i == 3; (state == Rebuilt) != want {
			t.Errorf("volume %d: expected rebuilt to be %t, got: %v", i, want, state)
		} else if want && !bytes.Equal(made[i].Bytes(), volumes[i]) {
			t.Errorf("volume %d: expected its bytes before the damage", i)
		}
	}
	if _, err := RepairRev5(asVolumes(broken), revs[:1], made.create); !errors.Is(err, ErrDamage) {
		t.Errorf("expected %v, got: %v", ErrDamage, err)
	}
	if _, err := RepairRev5(asVolumes(broken), []*Rev5{revs[0], revs[0]}, made.create); !errors.Is(err, ErrDuplicate) {
		t.Errorf("expected %v, got: %v", ErrDuplicate, err)
	}
	for _, at := range []int{0, 9, 20, 500} {
		b := bytes.Clone(files[0].Bytes())
		b[at]++
		if _, err := ParseRev5(bytes.NewReader(b), int64(len(b))); err == nil {
			t.Errorf("damage at %d: expected an error, got: none", at)
		}
	}
}

func TestRev3(t *testing.T) {
	t.Parallel()
	volumes := testVolumes()
	for _, b := range volumes {
		clear(b[len(b)-rev3Trailer:])
	}
	files := []*Memory{{}, {}, {}}
	if err := EncodeRev3(asVolumes(volumes), []io.WriterAt{files[0], files[1], files[2]}, true); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	revs := make([]*Rev3, len(files))
	for i, f := range files {
		var err error
		if revs[i], err = ParseRev3("", f, int64(len(f.Bytes()))); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if revs[i].Index != i || revs[i].Count != 3 || revs[i].Data != 4 {
			t.Errorf("expected volume %d of 3 for 4, got: %+v", i, revs[i])
		}
	}
	unchecked := func(v Volume) (VolumeState, bool, int64, error) { return Unchecked, false, v.Size, nil }

	for _, test := range []struct {
		name          string
		damaged, gone int
		revs          []*Rev3
		want          error
	}{
		{"a spare finds the damage", 1, -1, revs, nil},
		{"a missing volume", -1, 2, revs, nil},
		{"both", 0, 2, revs, nil},
		{"one spare cannot find it", 0, 2, revs[:2], ErrDisagree},
		{"no recovery volume", 0, 2, nil, ErrShards},
	} {
		broken := [][]byte{bytes.Clone(volumes[0]), bytes.Clone(volumes[1]), bytes.Clone(volumes[2]), volumes[3]}
		if test.damaged >= 0 {
			broken[test.damaged][100]++
		}
		if test.gone >= 0 {
			broken[test.gone] = nil
		}
		made := storages{}
		out, verified, err := RepairRev3(asVolumes(broken), 3, test.revs, unchecked, made.create)
		if verified != (err == nil) {
			t.Errorf("%s: expected verified to be %t, got: %t", test.name, err == nil, verified)
		}
		if !errors.Is(err, test.want) {
			t.Errorf("%s: expected %v, got: %v", test.name, test.want, err)
		}
		for i := range out {
			if want := i == test.damaged || i == test.gone; (out[i].State == Rebuilt) != want {
				t.Errorf("%s: volume %d: expected rebuilt to be %t, got: %v", test.name, i, want, out[i].State)
			} else if want && !bytes.Equal(made[i].Bytes(), volumes[i]) {
				t.Errorf("%s: volume %d: expected its bytes before the damage", test.name, i)
			}
		}
	}
}

// TestRev3Unverified holds that a repair without a spare recovery volume tells
// that damage in the other volumes can be in the one that was made.
func TestRev3Unverified(t *testing.T) {
	t.Parallel()
	volumes := testVolumes()
	for _, trailer := range []bool{true, false} {
		file := new(Memory)
		if trailer {
			for _, b := range volumes {
				clear(b[len(b)-rev3Trailer:])
			}
		}
		if err := EncodeRev3(asVolumes(volumes), []io.WriterAt{file}, trailer); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		rev, err := ParseRev3("set4_1_1.rev", file, int64(len(file.Bytes())))
		if err != nil || rev.Trailer != trailer {
			t.Fatalf("expected a volume with a trailer to be %t, got: %+v and %v", trailer, rev, err)
		}
		set := asVolumes(volumes)
		set[1] = Volume{}
		for _, state := range []VolumeState{Intact, Unchecked} {
			check := func(v Volume) (VolumeState, bool, int64, error) { return state, false, v.Size, nil }
			made := storages{}
			out, verified, err := RepairRev3(set, 1, []*Rev3{rev}, check, made.create)
			if err != nil || out[1].State != Rebuilt || !bytes.Equal(made[1].Bytes(), volumes[1]) {
				t.Errorf("expected volume 1 to be rebuilt, got: %+v and %v", out, err)
			}
			if verified != (state == Intact) {
				t.Errorf("%v: expected verified to be %t, got: %t", state, state == Intact, verified)
			}
		}
		volumes = testVolumes()
		if room, err := RoomRev3(asVolumes(volumes)); room || err != nil {
			t.Errorf("expected no room for a trailer, got: %t and %v", room, err)
		}
	}
}

func TestOldRevNames(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name                string
		data, count, number int
		ok                  bool
	}{
		{"set_4_2_1.rev", 4, 2, 1, true},
		{"dir/set.part4_2_2.rev", 4, 2, 2, true},
		{"set_255_1_1.rev", 255, 1, 1, true},
		{"set_24_12_22.part1.rev", 0, 0, 0, false},
		{"set_0_2_1.rev", 0, 0, 0, false},
		{"set_4_2_256.rev", 0, 0, 0, false},
		{"set_4_+2_1.rev", 0, 0, 0, false},
		{"4_2.rev", 0, 0, 0, false},
		{"", 0, 0, 0, false},
	} {
		data, count, number, ok := oldRevNumbers(test.name)
		if ok != test.ok || data != test.data || count != test.count || number != test.number {
			t.Errorf("%q: expected %d, %d, %d and %t, got: %d, %d, %d and %t", test.name,
				test.data, test.count, test.number, test.ok, data, count, number, ok)
		}
	}
}

func FuzzRepairShards(f *testing.F) {
	f.Add(testFile(f, "rar50.rar"), uint16(0))
	data := sample(700, 5)
	f.Add(append(append(append(data, 1), record5(f, sample(700, 5), 50, EncodeOptions{})...), 0), uint16(0))
	f.Fuzz(func(t *testing.T, b []byte, base uint16) {
		_, s, _, err := repair5(b, int64(base))
		if s == nil {
			return
		}
		if err == nil && s.Missing() != 0 {
			t.Errorf("expected no missing shards, got: %+v", s.Pieces)
		}
		_, _ = s.Start(), s.Origin()+s.End()
	})
}

func FuzzRepairSectors(f *testing.F) {
	f.Add(sample(1500, 6), sample(3*tagSize+Sector, 7), uint8(3), uint16(1500))
	data := sample(5000, 1)
	var record bytes.Buffer
	if _, err := EncodeRecord3(&record, bytes.NewReader(data), 5000, 2, EncodeOptions{}); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	f.Add(append(data[:700:700], data[800:]...), record.Bytes(), uint8(10), uint16(4900))
	f.Fuzz(func(t *testing.T, b, record []byte, sectors uint8, header uint16) {
		rec := &SectorRecord{
			Header: int64(min(int(header), len(b))), Sectors: int64(sectors), Data: volume(record),
			Parity: (int64(len(record)) - int64(sectors)*tagSize) / Sector,
		}
		s, err := rec.Locate(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return
		}
		if err := s.Solve(inMemory); err != nil {
			t.Errorf("expected no error, got: %v", err)
		}
		if err := readAt(s, make([]byte, s.Size), 0); err != nil && s.Size > 0 {
			t.Errorf("expected no error, got: %v", err)
		}
		_, _ = s.Start(), s.Origin()+s.End()
	})
}

func FuzzRev(f *testing.F) {
	file := new(Memory)
	if err := EncodeRev5(asVolumes(testVolumes()[2:]), []io.WriterAt{file}); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	f.Add("", file.Bytes(), sample(1000, 3))
	file = new(Memory)
	if err := EncodeRev3(asVolumes(testVolumes()[2:]), []io.WriterAt{file}, true); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	f.Add("", file.Bytes(), sample(1000, 3))
	f.Add("set_2_1_1.rev", sample(1000, 8), sample(1000, 3))
	f.Fuzz(func(_ *testing.T, name string, b, first []byte) {
		if rev, err := ParseRev5(bytes.NewReader(b), int64(len(b))); err == nil {
			volumes := make([]Volume, len(rev.Volumes))
			if len(volumes) > 0 {
				volumes[0] = volume(first)
			}
			if _, err := RepairRev5(volumes, []*Rev5{rev}, storages{}.create); err != nil {
				return
			}
		}
		if rev, err := ParseRev3(name, bytes.NewReader(b), int64(len(b))); err == nil {
			volumes := make([]Volume, rev.Data)
			volumes[0] = volume(first)
			check := func(v Volume) (VolumeState, bool, int64, error) { return Unchecked, false, v.Size, nil }
			if _, _, err := RepairRev3(volumes, rev.Count, []*Rev3{rev}, check, storages{}.create); err != nil {
				return
			}
		}
	})
}
