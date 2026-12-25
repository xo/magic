//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package archive

import (
	"bytes"
	"slices"

	"github.com/xo/magic/compress/quantum"
)

// cabQuantum decodes folder f of Quantum as cabextract 1.12 decodes it. Tests
// of cabinets made for the purpose showed these facts:
//
//   - The data of the blocks of the folder is one stream, with a byte 0xFF
//     after the data of each block.
//   - A frame decodes to 32768 bytes. After a whole frame, cabextract skips the
//     bytes up to the next 0xFF and that byte, and the next frame starts there.
//     So a frame can have any padding with no 0xFF. A frame that spans two
//     blocks fails, because it reads the 0xFF between them as its data.
//   - A match that passes the end of a frame is an error. cabextract stops at
//     the end of the last file, so what comes after it in its frame does not
//     matter.
//   - The size of a block after decoding is not used, but it must be from 1 to
//     32768. A block of more than cabInputMax bytes is an error.
//   - cabextract takes the stream 2 bytes at a time, from reads of 4096 bytes
//     over the ends of the blocks. It fails when it reads a bad block, whether
//     or not a frame needs its data. After the stream it reads 2 bytes of 0,
//     and fails when it takes more. quantum.Decoder.Ahead gives the bytes that
//     it takes after a frame.
//   - With a window below 32768 bytes, cabextract fails on some data that is
//     valid. See cabQuantumWindow.
func cabQuantum(b []byte, f cabFolder, reserve, end int, s *cabSink) bool {
	// The window of Quantum in a cabinet has 2^10 to 2^21 bytes.
	dec, err := quantum.NewDecoder(1 << f.window)
	if err != nil {
		return false
	}
	dec.OnMatch(newCABQuantumWindow(1<<f.window, s.files).match)
	// stream holds the data of the blocks up to the first bad block, which
	// starts at the offset bad of the stream, or at -1 when no block is bad.
	r := &cabReader{b: b, p: f.start}
	var stream []byte
	bad := -1
	for range f.blocks {
		block, usize, ok := cabBlock(r, reserve)
		if !ok || usize == 0 || usize > cabFrameSize || len(block) > cabInputMax {
			bad = len(stream)
			break
		}
		stream = append(append(stream, block...), 0xFF)
	}
	if bad < 0 {
		stream = append(stream, 0, 0)
	}
	// read reports whether cabextract can read the first n bytes.
	read := func(n int) bool {
		if bad >= 0 {
			n = (n + cabReadSize - 1) / cabReadSize * cabReadSize
			return n <= bad
		}
		return n <= len(stream)
	}
	var out []byte
	for p := 0; s.pos < end; {
		size := min(quantum.FrameSize, end-s.pos)
		if out, err = dec.Decode(out[:0], stream[min(p, len(stream)):], size); err != nil || size+dec.Overrun() > quantum.FrameSize {
			return false
		}
		p += dec.Used()
		if !read(p+dec.Ahead()) || !s.add(out) {
			return false
		}
		if size == quantum.FrameSize {
			i := bytes.IndexByte(stream[p:], 0xFF)
			if i < 0 {
				return false
			}
			p += i + 1
			if dec.Skip(i + 1); !read(p + dec.Ahead()) {
				return false
			}
		}
	}
	return true
}

// cabQuantumWindow holds the two faults of cabextract 1.12 with the window of
// Quantum. cabextract keeps the window in a buffer, which it fills from its
// start again and again. In a valid stream, no match passes the end of a
// buffer of 32768 bytes or more, because the end of a frame is there too. So
// the faults matter only for a smaller window:
//
//   - cabextract counts the bytes of a full buffer, but not when a match passes
//     the end of the buffer. Until it has counted one, a match that starts
//     before the start of the buffer fails.
//   - When a match passes the end of the buffer, and the file or the gap that
//     cabextract decodes ends before the end of the buffer, it fails.
type cabQuantumWindow struct {
	size    int64
	passed  int64 // the bytes of the buffers that are full
	counted bool  // cabextract counted a full buffer
	ends    []int // the starts and the ends of the files, in order
}

// newCABQuantumWindow returns the state for a window of size bytes and the
// files of the folder.
func newCABQuantumWindow(size int, files []cabFile) *cabQuantumWindow {
	w := &cabQuantumWindow{size: int64(size)}
	for _, f := range files {
		w.ends = append(w.ends, f.offset, f.offset+f.size)
	}
	slices.Sort(w.ends)
	return w
}

// match reports whether cabextract accepts the match of length bytes at pos.
func (w *cabQuantumWindow) match(pos int64, length, offset int) bool {
	if pos-w.passed >= w.size {
		w.passed = pos &^ (w.size - 1)
		w.counted = true
	}
	if !w.counted && int64(offset) > pos-w.passed {
		return false
	}
	if next := w.passed + w.size; pos+int64(length) > next {
		for len(w.ends) > 0 && int64(w.ends[0]) <= pos {
			w.ends = w.ends[1:]
		}
		if len(w.ends) > 0 && int64(w.ends[0]) < next {
			return false
		}
		w.passed = next
	}
	return true
}
