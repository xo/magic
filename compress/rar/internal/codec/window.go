// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/codec/packed_window.rs of the crate rars,
// at the commit that docs/upstream/upstreams.tsv names (D74).

package codec

// The window grows in steps, so that an archive that declares a large
// dictionary costs memory only for the bytes that it decodes (D74).
const (
	// flushSize is the number of decoded bytes that a decoder gathers
	// before it hands them on.
	flushSize = 64 << 10
	// windowSlack is the room of a window past its dictionary. It holds the
	// bytes that are not handed on yet, and the longest match after them.
	windowSlack = flushSize + 8<<10
	// minWindow is the size that a window starts with.
	minWindow = 2 * windowSlack
)

// window is a ring that holds the last bytes that a decoder wrote. The bytes
// of a match come from it.
type window struct {
	buf []byte
	// end is the index after the newest byte, and n the number of bytes that
	// a match can reach.
	end, n int
	// dict is the size of the dictionary, the most that n can be.
	dict int
}

// setDict sets the size of the dictionary, and keeps the newest bytes that
// fit in it.
func (w *window) setDict(size int) {
	w.dict = size
	w.n = min(w.n, size)
}

// reset forgets every byte.
func (w *window) reset() {
	w.n = 0
}

// room makes sure that n more bytes do not overwrite a byte that a match can
// reach. n is at most windowSlack.
func (w *window) room(n int) {
	if w.n+n <= len(w.buf) || len(w.buf)-windowSlack >= w.dict {
		return
	}
	size := max(minWindow, len(w.buf))
	for size < w.n+n {
		size *= 2
	}
	if size *= 2; size-windowSlack > w.dict {
		size = w.dict + windowSlack
	}
	buf := make([]byte, size)
	a, b := w.last(w.n)
	copy(buf[copy(buf, a):], b)
	w.buf, w.end = buf, w.n
}

// last gives the newest n bytes, which can wrap, oldest first.
func (w *window) last(n int) (a, b []byte) {
	if n <= w.end {
		return w.buf[w.end-n : w.end], nil
	}
	return w.buf[len(w.buf)-(n-w.end):], w.buf[:w.end]
}

// grown counts n bytes that were written at end.
func (w *window) grown(n int) {
	if w.end += n; w.end >= len(w.buf) {
		w.end -= len(w.buf)
	}
	w.n = min(w.n+n, w.dict)
}

// put writes one byte. room was called before it.
func (w *window) put(c byte) {
	w.buf[w.end] = c
	w.grown(1)
}

// fill writes n bytes of the value c.
func (w *window) fill(c byte, n int) {
	for n > 0 {
		k := min(n, len(w.buf)-w.end)
		run := w.buf[w.end : w.end+k]
		for i := range run {
			run[i] = c
		}
		w.grown(k)
		n -= k
	}
}

// copyMatch writes the n bytes that are dist bytes back. A match that reaches
// before the start of the window writes zeros, as WinRAR does.
func (w *window) copyMatch(dist int64, n int) {
	if dist <= 0 || dist > int64(w.n) {
		w.fill(0, n)
		return
	}
	d := int(dist)
	src := w.end - d
	if src < 0 {
		src += len(w.buf)
	}
	if w.end+n < len(w.buf) && src+n <= len(w.buf) {
		out := w.buf[w.end : w.end+n]
		if d >= n || src > w.end {
			copy(out, w.buf[src:src+n])
		} else {
			// The match reads bytes that it writes. Each copy doubles the run.
			run := w.buf[src : w.end+n]
			for k := d; k < len(run); k *= 2 {
				copy(run[k:], run[:k])
			}
		}
		w.grown(n)
		return
	}
	for range n {
		w.buf[w.end] = w.buf[src]
		if src++; src == len(w.buf) {
			src = 0
		}
		if w.end++; w.end == len(w.buf) {
			w.end = 0
		}
	}
	w.n = min(w.n+n, w.dict)
}

// forget takes back the newest n bytes. The bytes that they pushed out of the
// dictionary stay lost.
func (w *window) forget(n int64) {
	k := int(min(n, int64(w.n)))
	if w.end -= k; w.end < 0 {
		w.end += len(w.buf)
	}
	w.n -= k
}
