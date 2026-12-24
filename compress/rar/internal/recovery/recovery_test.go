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

func patchAll(b []byte, patches []Patch) []byte {
	out := make([]byte, len(b))
	if err := readAt(Patched(bytes.NewReader(b), patches), out, 0); err != nil {
		panic(err)
	}
	return out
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

func TestRepairArchive5(t *testing.T) {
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
			var out bytes.Buffer
			report, err := RepairArchive5(&out, bytes.NewReader(damaged), int64(len(damaged)), RepairOptions{})
			if err != nil {
				t.Fatalf("%d at %d%%: expected no error, got: %v", size, percent, err)
			}
			if !bytes.Equal(out.Bytes(), whole) {
				t.Errorf("%d at %d%%: expected the archive before the damage", size, percent)
			}
			if !report.Changed || !report.DataRepaired || report.RecordRebuilt != (p.RecoveryShards > lost) {
				t.Errorf("%d at %d%%: expected a repair, got: %+v", size, percent, report)
			}
		}
	}
}

func TestRepairArchive5TooMuchDamage(t *testing.T) {
	t.Parallel()
	data := sample(5000, 3)
	b := append(bytes.Clone(data), record5(t, data, 20, EncodeOptions{})...)
	b[0]++
	b[2000]++
	var out bytes.Buffer
	_, err := RepairArchive5(&out, bytes.NewReader(b), int64(len(b)), RepairOptions{})
	if !errors.Is(err, ErrDamage) {
		t.Errorf("expected %v, got: %v", ErrDamage, err)
	}
	if out.Len() != 0 {
		t.Errorf("expected no output, got: %d bytes", out.Len())
	}
	if _, err := FindRecord(bytes.NewReader(data), 0, int64(len(data))); !errors.Is(err, ErrChunk) {
		t.Errorf("expected %v, got: %v", ErrChunk, err)
	}
}

func TestRepairOfAnArchiveOfRars(t *testing.T) {
	t.Parallel()
	whole := testFile(t, "rar50.rar")
	r := bytes.NewReader(whole)
	rec, err := FindRecord(r, 0, int64(len(whole)))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if got := record5(t, whole[:rec.Protected], 50, EncodeOptions{}); !bytes.Equal(got, whole[rec.Start:rec.End]) {
		t.Errorf("expected the record of rars, got: %d other bytes", len(got))
	}
	// Cut in the record, the archive loses its end header too.
	cut := bytes.Clone(whole[:rec.End-10])
	var out bytes.Buffer
	report, err := RepairArchive5(&out, bytes.NewReader(cut), int64(len(cut)), RepairOptions{
		EndHeader: func(archive io.ReaderAt, size int64, tail []byte) ([]byte, error) {
			got := make([]byte, size)
			if err := readAt(archive, got, 0); err != nil {
				return nil, err
			}
			if !bytes.Equal(got, whole[:rec.End]) || len(tail) != 0 {
				t.Errorf("expected the repaired archive up to its end header, got: %d bytes and %x", size, tail)
			}
			return whole[rec.End:], nil
		},
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if !bytes.Equal(out.Bytes(), whole) || !report.RecordRebuilt || !report.EndRebuilt {
		t.Errorf("expected the whole archive, got: %+v", report)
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

func TestRepairSectors(t *testing.T) {
	t.Parallel()
	whole := testFile(t, "rar20.rar")
	mark := bytes.LastIndex(whole, []byte(protectMark))
	header := whole[mark-18:]
	p := ProtectRecord{
		Offset:  int64(mark - 18),
		Parity:  binary.LittleEndian.Uint16(header[12:]),
		Sectors: binary.LittleEndian.Uint32(header[14:]),
		Mark:    [8]byte([]byte(protectMark)),
	}
	record := header[protectHeadSize:][:RecordSize3(p.Offset, int64(p.Parity))]
	repair2 := func(b []byte) ([]Patch, error) {
		return RepairProtect(bytes.NewReader(b), int64(len(b)), p, bytes.NewReader(record), int64(len(record)))
	}
	checkSectors(t, "RAR 2", whole, p.Offset, int64(p.Parity), repair2)

	whole = testFile(t, "rar29.rar")
	start := int64(bytes.LastIndex(whole, []byte("RRProtect+")) - 32)
	parity := int64(binary.LittleEndian.Uint32(whole[start+42:]))
	record = whole[start+int64(binary.LittleEndian.Uint16(whole[start+5:])):][:RecordSize3(start, parity)]
	repair3 := func(b []byte) ([]Patch, error) {
		return RepairService(bytes.NewReader(b), start, bytes.NewReader(record), int64(len(record)))
	}
	checkSectors(t, "RAR 3", whole, start, parity, repair3)
	if _, err := RepairService(bytes.NewReader(whole), start, bytes.NewReader(record), int64(len(record)-1)); !errors.Is(err, ErrRecord) {
		t.Errorf("expected %v, got: %v", ErrRecord, err)
	}
}

func checkSectors(t *testing.T, name string, whole []byte, size, parity int64, repair func([]byte) ([]Patch, error)) {
	t.Helper()
	patches, err := repair(whole)
	if err != nil || len(patches) != 0 {
		t.Errorf("%s: expected no patches, got: %d and %v", name, len(patches), err)
	}
	b := bytes.Clone(whole)
	for i := range min(parity*Sector, size) {
		b[i] ^= 0xa5
	}
	if patches, err = repair(b); err != nil {
		t.Fatalf("%s: expected no error, got: %v", name, err)
	}
	if !bytes.Equal(patchAll(b, patches), whole) {
		t.Errorf("%s: expected the archive before the damage", name)
	}
	for i := int64(0); i < size; i += Sector {
		b[i] ^= 0xff
	}
	if _, err = repair(b); !errors.Is(err, ErrDamage) {
		t.Errorf("%s: expected %v, got: %v", name, ErrDamage, err)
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
	if err := EncodeRev3(asVolumes(volumes), []io.WriterAt{files[0], files[1], files[2]}); err != nil {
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
		out, err := RepairRev3(asVolumes(broken), 3, test.revs, unchecked, made.create)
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

func FuzzRepairArchive5(f *testing.F) {
	f.Add(testFile(f, "rar50.rar"))
	data := sample(700, 5)
	f.Add(append(append(append(data, 1), record5(f, sample(700, 5), 50, EncodeOptions{})...), 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		var out bytes.Buffer
		report, err := RepairArchive5(&out, bytes.NewReader(b), int64(len(b)), RepairOptions{})
		if err != nil && out.Len() != 0 {
			t.Errorf("expected no output with an error, got: %d bytes and %v", out.Len(), err)
		}
		if err == nil && report.Changed == bytes.Equal(out.Bytes(), b) {
			t.Errorf("expected a report that tells the change, got: %+v", report)
		}
	})
}

func FuzzRepairSectors(f *testing.F) {
	f.Add(sample(1500, 6), sample(3*tagSize+Sector, 7), uint16(1))
	f.Fuzz(func(_ *testing.T, b, record []byte, parity uint16) {
		size := int64(len(b))
		r := bytes.NewReader(b)
		patches, err := RepairService(r, size, bytes.NewReader(record), int64(len(record)))
		if err == nil {
			patchAll(b, patches)
		}
		p := ProtectRecord{Offset: size, Parity: parity, Sectors: uint32(size / Sector), Mark: [8]byte([]byte(protectMark))}
		if patches, err = RepairProtect(r, size, p, bytes.NewReader(record), int64(len(record))); err == nil {
			patchAll(b, patches)
		}
	})
}

func FuzzRev(f *testing.F) {
	file := new(Memory)
	if err := EncodeRev5(asVolumes(testVolumes()[2:]), []io.WriterAt{file}); err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	f.Add("", file.Bytes(), sample(1000, 3))
	file = new(Memory)
	if err := EncodeRev3(asVolumes(testVolumes()[2:]), []io.WriterAt{file}); err != nil {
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
			if _, err := RepairRev3(volumes, rev.Count, []*Rev3{rev}, check, storages{}.create); err != nil {
				return
			}
		}
	})
}
