package rules

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The table is the form of a Database that the package embeds (D35). It is
// smaller than magic.mgc, and it compresses well, because it stores each
// field as a column:
//
//	"MAGT" version uint8
//	count of set 0, count of set 1     uvarint each
//	the bytes tableBytes of the fixed fields of each entry, the first byte
//	of every entry first, then the second byte of every entry, and so on.
//	The line number is the difference from the line of the entry before.
//	the number of each entry that compares one, in columns as above
//	the value of each other entry, one after the other
//	then, for desc, MIME, Apple and ext in turn, the text of each entry with
//	a NUL after it
//
// The fixed fields are the first 32 bytes of Encode. The size of a value is
// valueSize. A table holds what a Rule holds. It leaves out the strength
// annotation, which only the compiler reads, and the name of the file that
// libmagic tucks after an empty description, which nothing reads.

const (
	tableMagic   = "MAGT"
	tableVersion = 4
	fixedSize    = 32
)

// tableBytes are the bytes of the fixed fields that a table holds. Bytes 3,
// 10 and 11 are factor, cond and factor_op.
const tableBytes = "\x00\x01\x02\x04\x05\x06\x07\x08\x09\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"

// Table is a Database as the engine reads it. The two sets are the ones of
// Database.
type Table struct {
	Sets [2][][]Rule
	// Regexes is how many rules are of the type regex.
	Regexes int
}

// Rule is one line of a rule, as the engine reads it: an Entry without its
// zeros, in about a quarter of the memory.
type Rule struct {
	Flag      Flag
	ContLevel uint8
	Reln      byte
	Vallen    uint8
	Type      Type
	InType    Type
	InOp      uint8
	MaskOp    uint8
	Offset    int32
	InOffset  int32
	Lineno    uint32
	Mask      uint64
	// Num is the value of a type that compares a number, as its bits. For a
	// regex, it is the number of the rule among those of the type regex.
	Num uint64
	// Value is the value of any other type.
	Value string
	// Desc, MIME, Apple and Ext end at their first NUL.
	Desc, MIME, Apple, Ext string
}

// StrRange is the range of a string type, such as the 100 of search/100.
func (r *Rule) StrRange() uint32 { return uint32(r.Mask) }

// StrFlags holds the modifiers of a string type.
func (r *Rule) StrFlags() uint32 { return uint32(r.Mask >> 32) }

// valueSize returns the size of the value of r, or -1 when r compares a
// number. Only a string type sets Vallen.
func (r *Rule) valueSize() int {
	switch {
	case r.Vallen != 0:
		return int(r.Vallen)
	case r.Type == GUID || r.Type == LEGUID || r.Type == BEGUID:
		return 16
	}
	return -1
}

// setFixed sets the fields of r from the first 32 bytes of Encode.
func (r *Rule) setFixed(b *[fixedSize]byte) {
	r.Flag = Flag(le.Uint16(b[0:]))
	r.ContLevel = b[2]
	r.Reln = b[4]
	r.Vallen = b[5]
	r.Type = Type(b[6])
	r.InType = Type(b[7])
	r.InOp = b[8]
	r.MaskOp = b[9]
	r.Offset = int32(le.Uint32(b[12:]))
	r.InOffset = int32(le.Uint32(b[16:]))
	r.Lineno = le.Uint32(b[20:])
	r.Mask = le.Uint64(b[24:])
}

// Rule returns e as the engine reads it, with no number for a regex.
func (e *Entry) Rule() Rule {
	var r Rule
	b := e.Encode()
	r.setFixed((*[fixedSize]byte)(b[:]))
	if n := r.valueSize(); n >= 0 {
		r.Value = string(e.Value[:n])
	} else {
		r.Num = le.Uint64(e.Value[:])
	}
	r.Desc, r.MIME = e.DescString(), e.MIMEString()
	r.Apple, r.Ext = cString(e.Apple[:]), cString(e.Ext[:])
	return r
}

// MarshalTable writes db as a table.
func (db *Database) MarshalTable() []byte {
	var enc [][EntrySize]byte
	var all []Rule
	out := append([]byte(tableMagic), tableVersion)
	var prev uint32
	for _, set := range db.Sets {
		n := 0
		for _, g := range set {
			for i := range g {
				b := g[i].Encode()
				// The line numbers grow by little from one entry to the
				// next, so their differences compress better than the
				// numbers.
				le.PutUint32(b[20:], g[i].Lineno-prev)
				prev = g[i].Lineno
				enc = append(enc, b)
				all = append(all, g[i].Rule())
				n++
			}
		}
		out = binary.AppendUvarint(out, uint64(n))
	}
	for _, c := range []byte(tableBytes) {
		for i := range enc {
			out = append(out, enc[i][c])
		}
	}
	for c := range 8 {
		for i := range all {
			if all[i].valueSize() < 0 {
				out = append(out, byte(all[i].Num>>(8*c)))
			}
		}
	}
	for i := range all {
		out = append(out, all[i].Value...)
	}
	for c := range 4 {
		for i := range all {
			r := &all[i]
			out = append(out, [...]string{r.Desc, r.MIME, r.Apple, r.Ext}[c]...)
			out = append(out, 0)
		}
	}
	return out
}

var le = binary.LittleEndian

// errTable is the error of a table that cannot be read.
var errTable = errors.New("reading the table: bad table")

// UnmarshalTable reads a table that MarshalTable wrote.
func UnmarshalTable(b []byte) (*Table, error) {
	const header = len(tableMagic) + 1
	if len(b) < header || string(b[:header]) != tableMagic+string(rune(tableVersion)) {
		return nil, fmt.Errorf("%w: no header", errTable)
	}
	p := header
	var counts [2]int
	for i := range counts {
		n, w := binary.Uvarint(b[p:])
		if w <= 0 || n > uint64(len(b)) {
			return nil, errTable
		}
		counts[i] = int(n)
		p += w
	}
	all := make([]Rule, counts[0]+counts[1])
	total := len(all)
	if len(b)-p < total*len(tableBytes) {
		return nil, errTable
	}
	var t Table
	var prev uint32
	nums := 0
	for i := range all {
		var f [fixedSize]byte
		for k := range len(tableBytes) {
			f[tableBytes[k]] = b[p+k*total+i]
		}
		r := &all[i]
		r.setFixed(&f)
		prev += r.Lineno
		r.Lineno = prev
		if r.valueSize() < 0 {
			nums++
		}
	}
	p += total * len(tableBytes)
	if len(b)-p < nums*8 {
		return nil, errTable
	}
	// Every string of a rule is a part of text.
	text := string(b[p+nums*8:])
	for i := range all {
		r := &all[i]
		n := r.valueSize()
		if n < 0 {
			for c := range 8 {
				r.Num |= uint64(b[p+c*nums]) << (8 * c)
			}
			p++
		} else {
			if n > len(text) {
				return nil, errTable
			}
			r.Value, text = text[:n], text[n:]
		}
		if r.Type == Regex {
			r.Num = uint64(t.Regexes)
			t.Regexes++
		}
	}
	for c := range 4 {
		for i := range all {
			n := strings.IndexByte(text, 0)
			if n < 0 {
				return nil, errTable
			}
			r := &all[i]
			*[...]*string{&r.Desc, &r.MIME, &r.Apple, &r.Ext}[c] = text[:n]
			text = text[n+1:]
		}
	}
	if text != "" {
		return nil, errTable
	}
	for s, n := range counts {
		set := all[:n]
		all = all[n:]
		// A rule starts at each entry of level 0.
		for len(set) > 0 {
			j := 1
			for j < len(set) && set[j].ContLevel != 0 {
				j++
			}
			t.Sets[s] = append(t.Sets[s], set[:j:j])
			set = set[j:]
		}
	}
	return &t, nil
}
