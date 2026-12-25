package engine

import (
	"io"
	"io/fs"
	"slices"
	"sync"

	"github.com/xo/magic/internal/rules"
)

// Shared is what the walks of one detection share. libmagic runs once for
// each form of a result, and so does the port (D46). Most of what a walk
// finds does not depend on the form: which rules cannot match, the encoding
// of the text, the data inside compressed data and the content of the file.
// The first walk that needs one of these finds it, and the others read it.
//
// The calls that share one must have the same input, and the same Call but
// for the flags that name a form and Continue. They must not run at once.
// The zero value is ready to use. Close must be called after the last call.
type Shared struct {
	passes  []*pass
	texts   []*encodingResult
	windows windows
	jsons   []jsonData
	// decoded holds what each compressed data held.
	decoded []decoded
	// buf is the content of a regular file, and f is the file, which stays
	// open until Close.
	buf *buffer
	f   fs.File
	// pooled are the buffers that Close gives back.
	pooled [][]byte
}

// Close closes the file that the calls read, and gives back their buffers.
// The Shared cannot be used after it.
func (sh *Shared) Close() {
	if sh.f != nil {
		// The file is only read, so an error of Close changes nothing.
		_ = sh.f.Close()
	}
	for _, b := range sh.pooled {
		putBuffer(b, len(b))
	}
	sh.pooled = nil
}

// buffers holds buffers that no detection uses, each a *[]byte (D42). Every
// byte of a buffer in it is 0, so it keeps nothing of what a detection read.
var buffers sync.Pool

// getBuffer returns a buffer of n zeros.
func getBuffer(n int) []byte {
	if p, _ := buffers.Get().(*[]byte); p != nil && cap(*p) >= n {
		return (*p)[:n]
	}
	return make([]byte, n)
}

// putBuffer clears the first n bytes of b, which are all that the caller
// used, and gives b back.
func putBuffer(b []byte, n int) {
	clear(b[:n])
	buffers.Put(&b)
}

// newBuffer returns a buffer of n zeros. Close gives it back, unless the call
// looks inside compressed data, because a decoder of the program can keep
// what it reads.
func (st *state) newBuffer(n int) []byte {
	b := getBuffer(n)
	if st.flags&Compress == 0 {
		st.shared.pooled = append(st.shared.pooled, b)
	}
	return b[:n:n]
}

// minRead is the least that ReadAll reads at once.
const minRead = 512

// ReadAll reads r to its end, or to limit bytes. The caller can give the
// bytes back with Release.
func ReadAll(r io.Reader, limit int) ([]byte, error) {
	b := getBuffer(0)
	for len(b) < limit {
		// Read can write to every byte that it gets, so ReadAll gives it no
		// more than Release clears.
		n := min(max(len(b), minRead), limit-len(b))
		b = slices.Grow(b, n)
		end := len(b) + n
		got, err := r.Read(b[len(b):end:end])
		b = b[:len(b)+got]
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err //nolint:wrapcheck // DetectReader wraps it
		}
	}
	return b, nil
}

// Release gives back the bytes of ReadAll, which nothing can read after it.
func Release(b []byte) {
	putBuffer(b, min(2*len(b)+minRead, cap(b)))
}

// same reports whether a and b are the same part of memory. An empty slice
// is the same as no other.
func same(a, b []byte) bool {
	return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0]
}

// pass is a list of rules that match tries on one buffer. It remembers the
// rules that cannot match. Whether a rule can match depends on the first
// line of the rule, and not on the flags of the output, except for use and
// indirect, whose rules are always kept.
type pass struct {
	rules [][]rules.Rule

	// The buffer, and how the rules are tried on it.
	data []byte
	file *fileInfo
	mode rules.Flag
	text bool

	// upto is how many rules were tried, and kept holds those of them that
	// can match.
	upto int
	kept []int32
	// set is the number of the rule after the first one that set the buffer
	// of match, or 0 before that.
	set int32
}

// pass returns the pass over the rules for mode on b.
func (st *state) pass(b *buffer, mode rules.Flag, text bool) *pass {
	for _, p := range st.shared.passes {
		if same(p.data, b.data) && p.file == b.file && p.mode == mode && p.text == text {
			return p
		}
	}
	set := st.e.bin
	if mode == rules.FlagTextTest {
		set = st.e.text
	}
	p := &pass{rules: set, data: b.data, file: b.file, mode: mode, text: text}
	st.shared.passes = append(st.shared.passes, p)
	return p
}

// rule returns rule k of the rules that can match, or nil after the last.
func (p *pass) rule(k int) []rules.Rule {
	if k == len(p.kept) {
		if p.upto == len(p.rules) {
			return nil
		}
		p.kept = append(p.kept, int32(p.upto))
		p.upto++
	}
	return p.rules[p.kept[k]]
}

// setBefore reports whether a rule before rule k set the buffer of match.
func (p *pass) setBefore(k int) bool {
	return p.set > 0 && p.kept[k] >= p.set
}

// drop forgets rule k, which cannot match, when it is the newest. It returns
// the number of the rule before the next one.
func (p *pass) drop(k int) int {
	if k != len(p.kept)-1 {
		return k
	}
	p.kept = p.kept[:k]
	return k - 1
}

// jsonData is what jsonParse returns for data.
type jsonData struct {
	data []byte
	kind int
}

// decoded is the data inside the compressed data old, as uncompress returns
// it.
type decoded struct {
	old []byte
	i   int
	rv  int
	out []byte
}

// decode is uncompress, once for a detection.
func (st *state) decode(i int, old []byte) (int, []byte) {
	for _, d := range st.shared.decoded {
		if d.i == i && same(d.old, old) {
			return d.rv, d.out
		}
	}
	rv, out := st.uncompress(i, old)
	st.shared.decoded = append(st.shared.decoded, decoded{old, i, rv, out})
	return rv, out
}
