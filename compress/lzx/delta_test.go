package lzx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

// decodeDelta decodes the frames of data with d.
func decodeDelta(t *testing.T, d *Decoder, frames [][]byte, length int) []byte {
	t.Helper()
	var out []byte
	for i, f := range frames {
		var err error
		if out, err = d.Decode(out, f, min(FrameSize, length-len(out))); err != nil {
			t.Fatalf("frame %d: expected no error, got: %v", i, err)
		}
	}
	return out
}

// newVersion returns a changed copy of old, as a new version of a file: it
// changes some bytes, takes some away and adds others.
func newVersion(old []byte, n int) []byte {
	b := make([]byte, 0, n+2000)
	for i := 0; len(b) < n; i++ {
		at := i * 9001 % max(1, len(old)-9000)
		b = append(b, old[at:min(len(old), at+100+i*977%9000)]...)
		b = append(b, byte(i), byte(i>>8), 'x')
		if i%7 == 0 {
			b = append(b, make([]byte, i*331%2000)...)
		}
	}
	return b[:n]
}

// TestDeltaRoundTrip compresses samples as LZX DELTA with the encoder of the
// tests, with and without reference data, and decodes them twice, with a
// reset between.
func TestDeltaRoundTrip(t *testing.T) {
	t.Parallel()
	old := sample(200000, 21)
	all := []int{verbatim, uncompressed, alignedBlock}
	for _, tt := range []struct {
		name string
		enc  encoder
		data []byte
	}{
		{"no reference data", encoder{windowSize: 1 << 17, blockSize: 20001, kinds: all}, sample(250000, 7)},
		{"zeros", encoder{windowSize: 1 << 17, blockSize: 1 << 20, kinds: []int{verbatim}}, make([]byte, 100000)},
		{"new version", encoder{windowSize: 1 << 19, ref: old, blockSize: 50000, kinds: []int{verbatim, alignedBlock}}, newVersion(old, 150000)},
		{"mixed", encoder{windowSize: 1 << 19, ref: old, e8size: 9000000, blockSize: 9999, kinds: all}, newVersion(old, 200001)},
		{"over the window", encoder{windowSize: 1 << 17, ref: old[:100000], blockSize: 30000, kinds: []int{alignedBlock}}, newVersion(old, 500000)},
		{"short", encoder{windowSize: 1 << 17, ref: old[:10], blockSize: 100, kinds: []int{verbatim}}, old[2:9]},
		{"empty", encoder{windowSize: 1 << 17, ref: old, blockSize: 100, kinds: []int{verbatim}}, nil},
	} {
		tt.enc.delta = true
		frames := tt.enc.encode(tt.data)
		if want := max((len(tt.data)+FrameSize-1)/FrameSize, 1); len(frames) != want {
			t.Fatalf("%s: expected %d frames, got: %d", tt.name, want, len(frames))
		}
		d, err := NewDeltaDecoder(tt.enc.windowSize, tt.enc.ref)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for range 2 {
			if got := decodeDelta(t, d, frames, len(tt.data)); !bytes.Equal(got, tt.data) {
				t.Errorf("%s: the decoded data differs from the sample at byte %d", tt.name, diff(got, tt.data))
			}
			d.Reset()
		}
	}
}

// TestDeltaWindows decodes a stream for each window, with reference data that
// fills most of it, so that the matches use the highest position slots.
func TestDeltaWindows(t *testing.T) {
	t.Parallel()
	for shift := 17; shift <= 25; shift++ {
		size := 1 << shift
		// The data takes 3 frames, and the reference data the rest.
		ref := make([]byte, size-3*FrameSize)
		copy(ref, sample(15000, 31))
		copy(ref[len(ref)-10000:], sample(10000, 32))
		data := newVersion(sample(20000, 33), 3*FrameSize-5)
		copy(data[40000:], ref[len(ref)-10000:])
		// The start of the reference data, from almost a window back.
		copy(data[82000:], ref[:15000])
		enc := encoder{windowSize: size, delta: true, ref: ref, blockSize: 30000, kinds: []int{verbatim, alignedBlock}}
		frames := enc.encode(data)
		d, err := NewDeltaDecoder(size, ref)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got := decodeDelta(t, d, frames, len(data)); !bytes.Equal(got, data) {
			t.Errorf("window 2^%d: the decoded data differs from the sample at byte %d", shift, diff(got, data))
		}
		if enc.top != d.slots-1 {
			t.Errorf("window 2^%d: expected a match in slot %d, got: %d", shift, d.slots-1, enc.top)
		}
	}
}

// TestDeltaSpecification decodes the two examples of [MS-PATCH]: the bytes of
// section 3, and the tokens of section 2.1.3, whose first match reaches the
// reference data.
func TestDeltaSpecification(t *testing.T) {
	t.Parallel()
	stream := []byte{
		0x14, 0x00, 0x00, 0x30, 0x30, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63, 0x00,
	}
	d, err := NewDeltaDecoder(1<<17, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	size := binary.LittleEndian.Uint16(stream)
	got, err := d.Decode(nil, stream[2:2+size], 3)
	if err != nil || string(got) != "abc" {
		t.Errorf("expected %q, got: %q, %v", "abc", got, err)
	}
	if d.Used() != int(size) {
		t.Errorf("expected %d bytes read, got: %d", size, d.Used())
	}

	tokens := []token{{lit: 'a'}, {lit: 'b'}, {lit: 'c'}, {n: 3, off: 10}, {n: 3, off: 6}, {lit: 'e'}}
	frame := deltaFrame(tokens, 10)
	if d, err = NewDeltaDecoder(1<<17, []byte("ABCDEFGHIJ")); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	got, err = d.Decode(nil, frame, 10)
	if err != nil || string(got) != "abcDEFabce" {
		t.Errorf("expected %q, got: %q, %v", "abcDEFabce", got, err)
	}
	// With 1 byte less of reference data, the first match reaches too far.
	if d, err = NewDeltaDecoder(1<<17, []byte("BCDEFG")); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, err = d.Decode(nil, frame, 10); !errors.Is(err, ErrCorrupt) {
		t.Errorf("expected %v, got: %v", ErrCorrupt, err)
	}
}

// deltaFrame returns a frame of LZX DELTA with one verbatim block, which
// holds tokens and gives n bytes.
func deltaFrame(tokens []token, n int) []byte {
	e := encoder{windowSize: 1 << 17, delta: true, slots: 34, kind: verbatim, length: n, r: [3]uint32{1, 1, 1}}
	e.main, e.lens = make([]uint8, 256+8*e.slots), make([]uint8, 249)
	e.w.write(0, 1)
	e.block(tokens, n)
	e.w.flush()
	return e.w.out
}

// TestDeltaExtraLength decodes matches of each form of the extra length, at
// the ends of its range.
func TestDeltaExtraLength(t *testing.T) {
	t.Parallel()
	for _, n := range []int{256, 257, 258, 512, 513, 1536, 1537, 5632, 5633, FrameSize - 1} {
		d, err := NewDeltaDecoder(1<<17, nil)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		got, err := d.Decode(nil, deltaFrame([]token{{lit: 'z'}, {n: n, off: 1}}, n+1), n+1)
		if err != nil || !bytes.Equal(got, bytes.Repeat([]byte("z"), n+1)) {
			t.Errorf("%d: expected a match of %d bytes, got: %d bytes, %v", n, n, len(got)-1, err)
		}
	}
	// The form of 15 bits can hold a short length too.
	var w bitWriter
	w.write(0b111, 3)
	w.write(5, 15)
	w.flush()
	if got, err := extraLength(&bitReader{src: w.out}); err != nil || got != 5 {
		t.Errorf("expected 5, got: %d, %v", got, err)
	}
	if _, err := extraLength(&bitReader{}); !errors.Is(err, ErrCorrupt) {
		t.Errorf("expected %v, got: %v", ErrCorrupt, err)
	}
}

// TestDeltaErrors gives NewDeltaDecoder windows that LZX DELTA does not have,
// and decodes a match that passes the end of its frame.
func TestDeltaErrors(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, 1 << 15, 1 << 16, 1<<17 + 1, 1 << 26} {
		if _, err := NewDeltaDecoder(size, nil); err == nil {
			t.Errorf("window %d: expected an error", size)
		}
	}
	d, err := NewDeltaDecoder(1<<17, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	frame := deltaFrame([]token{{lit: 'z'}, {n: 300, off: 1}}, 301)
	if _, err := d.Decode(nil, frame, 200); !errors.Is(err, ErrCorrupt) {
		t.Errorf("expected %v, got: %v", ErrCorrupt, err)
	}
}

// TestDeltaMemory makes sure that the window grows with the output, and not
// to the size that a caller read from a file.
func TestDeltaMemory(t *testing.T) {
	t.Parallel()
	d, err := NewDeltaDecoder(1<<25, nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	enc := encoder{windowSize: 1 << 25, delta: true, blockSize: 1 << 20, kinds: []int{verbatim}}
	data := sample(300000, 41)
	if got := decodeDelta(t, d, enc.encode(data), len(data)); !bytes.Equal(got, data) {
		t.Errorf("the decoded data differs from the sample at byte %d", diff(got, data))
	}
	if len(d.win) > 1<<20 {
		t.Errorf("expected a window of 2^20 bytes at most, got: %d", len(d.win))
	}
}

// TestLongMatchesOfCAB makes sure that a match of 257 bytes has no extra
// length outside LZX DELTA.
func TestLongMatchesOfCAB(t *testing.T) {
	t.Parallel()
	data := make([]byte, 100000)
	enc := encoder{windowSize: 1 << 17, blockSize: 1 << 20, kinds: []int{verbatim}}
	if got := decodeFrames(t, 1<<17, 0, enc.encode(data), len(data)); !bytes.Equal(got, data) {
		t.Errorf("the decoded data differs from the zeros at byte %d", diff(got, data))
	}
}

// FuzzDeltaDecoder decodes any data as the frames of a stream of LZX DELTA
// with reference data. It must not panic, and must stop. It also compresses
// the data against the reference data, and decodes it again.
func FuzzDeltaDecoder(f *testing.F) {
	ref := sample(5000, 51)
	enc := encoder{windowSize: 1 << 17, delta: true, ref: ref, e8size: 1000, blockSize: 5000, kinds: []int{verbatim, alignedBlock, uncompressed}}
	for _, fr := range enc.encode(newVersion(ref, 2*FrameSize)) {
		f.Add(fr)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := NewDeltaDecoder(1<<17, ref)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for _, part := range [][]byte{b, b[len(b)/2:], b} {
			out, err := d.Decode(nil, part, FrameSize)
			if err != nil {
				if !errors.Is(err, ErrCorrupt) {
					t.Fatalf("expected %v, got: %v", ErrCorrupt, err)
				}
				break
			}
			if len(out) != FrameSize {
				t.Fatalf("expected %d bytes, got: %d", FrameSize, len(out))
			}
		}
		enc := encoder{windowSize: 1 << 17, delta: true, ref: ref, blockSize: 3000, kinds: []int{verbatim, alignedBlock, uncompressed}}
		d.Reset()
		if got := decodeDelta(t, d, enc.encode(b), len(b)); !slices.Equal(got, b) {
			t.Fatalf("expected the input back, got: %d bytes that differ at byte %d", len(got), diff(got, b))
		}
	})
}
