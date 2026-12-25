package rules

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/xo/magic/internal/rules"
)

// Feature is a file of rules, made to run some features of the rule format,
// with the data that the rules read. The description of each line starts with
// "[" and the number of the line, so a test can tell which lines matched.
type Feature struct {
	Name   string
	Rules  string
	Inputs [][]byte
}

// Features returns the rules that run each type, relation, operator, modifier
// and form of an offset of the rule format, as doc/magic.man and
// src/apprentice.c of file describe them (docs/PLAN.md, the testing plan).
//
// TestFeaturesMatchFile compares what the compilers of libmagic and of the
// port make of them. TestFeaturesMatchTheOracle compares the answers, and
// fails when a feature that a rule can use has no line that matched.
func Features() []Feature {
	var fs []Feature
	for t := rules.Byte; t.String() != "invalid"; t++ {
		if size := NumberSize(t); size > 0 {
			fs = append(fs, numberFeatures(t, size)...)
		}
	}
	fs = append(fs, integerNames(), stringFeature())
	fs = append(fs, stringModifiers(), searchFeature(), regexFeature(), pstringFeature(), string16Feature())
	fs = append(fs, octalFeature(), guidFeature(), derFeature())
	fs = append(fs, offsetFeature(), indirectOffsets("", ".", ""), indirectOffsets("", ",", ""))
	fs = append(fs, indirectOffsets("^", ".", ""), nestedOffsets(), endOffsets(), relativeOffsets())
	fs = append(fs, useFeature(), flipFeature(), indirectFeature(), defaultFeature(), unsetFeature(), rangeFeature())
	fs = append(fs, annotations(), strengths(), descriptions(), testKinds())
	return append(fs, faults()...)
}

// file writes a file of rules, a line at a time.
type file struct {
	sb strings.Builder
	n  int
}

// line adds one line as it is.
func (f *file) line(format string, args ...any) {
	fmt.Fprintf(&f.sb, format+"\n", args...)
	f.n++
}

// rule adds a rule without its description, and describes it with its number
// and value, a printf format or "".
func (f *file) rule(rule, value string) {
	f.n++
	fmt.Fprintf(&f.sb, "%s\t[%d", rule, f.n)
	if value != "" {
		f.sb.WriteString("=" + value)
	}
	f.sb.WriteString("]\n")
}

func (f *file) feature(name string, inputs ...string) Feature {
	out := Feature{Name: name, Rules: f.sb.String()}
	for _, in := range inputs {
		out.Inputs = append(out.Inputs, []byte(in))
	}
	return out
}

// head starts the data of each feature. The rules at level 0 look for it.
const head = "FEAT"

// NumberSize returns the size of the value of a type that holds a number that
// a rule can compare, or 0.
func NumberSize(t rules.Type) int {
	switch t {
	case rules.Byte:
		return 1
	case rules.Short, rules.BEShort, rules.LEShort, rules.MSDOSDate, rules.LEMSDOSDate, rules.BEMSDOSDate,
		rules.MSDOSTime, rules.LEMSDOSTime, rules.BEMSDOSTime:
		return 2
	case rules.Long, rules.BELong, rules.LELong, rules.MELong, rules.Date, rules.BEDate, rules.LEDate,
		rules.MEDate, rules.LDate, rules.BELDate, rules.LELDate, rules.MELDate, rules.Float,
		rules.BEFloat, rules.LEFloat:
		return 4
	case rules.Quad, rules.LEQuad, rules.BEQuad, rules.QDate, rules.LEQDate, rules.BEQDate, rules.QLDate,
		rules.LEQLDate, rules.BEQLDate, rules.QWDate, rules.LEQWDate, rules.BEQWDate, rules.Offset,
		rules.Double, rules.BEDouble, rules.LEDouble:
		return 8
	}
	return 0
}

// isFloat reports whether t is a float or a double.
func isFloat(t rules.Type) bool {
	switch t {
	case rules.Float, rules.BEFloat, rules.LEFloat, rules.Double, rules.BEDouble, rules.LEDouble:
		return true
	}
	return false
}

// NumberFormats returns the printf formats for a value of t.
func NumberFormats(t rules.Type, unsigned bool) []string {
	switch t {
	case rules.Byte:
		if unsigned {
			return []string{"%u", "%#x", "%o", "%.3u"}
		}
		return []string{"%d", "%x", "%i", "%c", "%-5d"}
	case rules.Short, rules.BEShort, rules.LEShort, rules.Long, rules.BELong, rules.LELong, rules.MELong:
		if unsigned {
			return []string{"%u", "%#x", "%o", "%X", "%08x"}
		}
		return []string{"%d", "%x", "%i", "%+d", "%.8d"}
	case rules.Quad, rules.LEQuad, rules.BEQuad, rules.Offset:
		if unsigned {
			return []string{"%llu", "%#llx", "%llo", "%llX"}
		}
		return []string{"%lld", "%llx", "%lli", "%+lld"}
	}
	if isFloat(t) {
		return []string{"%g", "%f", "%.2f", "%e", "%10.3f"}
	}
	return []string{"%s", "%-30s", "%.11s"}
}

// numberInputs is the data that the rules of a number read, after head: the
// ends of each range, and values that differ in each order of bytes.
var numberInputs = func() []string {
	le := binary.LittleEndian
	values := []uint64{
		0, 1, 5, 7, 0x40, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0x7fffffff, 0x80000000, 0xffffffff,
		0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff, 0x0807060504030201,
		0x5bf5e7f05bf5e7f0, 0x12345678, 132223104000000000,
		uint64(math.Float32bits(1.5)), uint64(math.Float32bits(-2)), 0x7fc00000,
		math.Float64bits(1.5), math.Float64bits(-2), math.Float64bits(math.NaN()),
	}
	// Each value gives three inputs, and four more are cut short.
	out := make([]string, 0, 3*len(values)+4)
	for _, v := range values {
		var b [8]byte
		le.PutUint64(b[:], v)
		out = append(out, head+string(b[:]))
		binary.BigEndian.PutUint64(b[:], v)
		out = append(out, head+string(b[:]))
		binary.BigEndian.PutUint32(b[:], uint32(v))
		binary.BigEndian.PutUint16(b[4:], uint16(v))
		out = append(out, head+string(b[:]))
	}
	// Data that ends in the value.
	for _, n := range []int{0, 1, 3, 7} {
		out = append(out, head+"\x05\x00\x00\x00\x00\x00\x00\x00"[:n])
	}
	return out
}()

// integers are the values of the rules of an integer of size bytes. libmagic
// refuses a value that does not fit.
func integers(size int, unsigned bool) []string {
	out := []string{"0", "1", "4", "0x05", "0101"}
	bits := uint(8 * size)
	if unsigned {
		return append(out, fmt.Sprint(uint64(1)<<(bits-1)), fmt.Sprintf("%#x", uint64(math.MaxUint64)>>(64-bits)))
	}
	return append(out, "-1", fmt.Sprint(int64(math.MaxInt64)>>(64-bits)), fmt.Sprint(int64(math.MinInt64)>>(64-bits)))
}

// numberFeatures are the rules of a number: each relation with each value,
// and each operator.
func numberFeatures(t rules.Type, size int) []Feature {
	var out []Feature
	for _, unsigned := range []bool{false, true} {
		if unsigned && isFloat(t) {
			// The prefix u of a float only sets a flag.
			continue
		}
		name := t.String()
		if unsigned {
			name = "u" + name
		}
		formats := NumberFormats(t, unsigned)
		var under, top file
		k := 0
		add := func(test string) {
			format := formats[k%len(formats)]
			k++
			under.rule(">4\t"+name+test, format)
			top.rule("4\t"+name+test, format)
		}
		under.rule("0\tstring/b\t"+head, "")

		values := integers(size, unsigned)
		relations := []string{"", "=", "==", "!", "<", ">", "&", "&=", "^", "^="}
		ops := []string{"&0x0f", "|0x81", "^0x55", "+3", "-3", "*3", "/3", "%7", "+0", "&0x7fUL", "~", "~&0x0f"}
		if isFloat(t) {
			values = []string{"0", "1.5", "-2", "1e10", "0x1p3", "inf", "nan", "-0.5e-3"}
			relations = []string{"", "=", "!", "<", ">"}
			ops = []string{"+3", "-3", "*3", "/3", "+0", "&3", "~", "+-1", "--4", "*-2", "/-2", "*0x80000000"}
		}
		for _, op := range ops {
			add(op + "\tx")
			add(op + "\t>2")
			add(op + "\t!5")
		}
		add("\tx")
		for _, v := range values {
			for _, r := range relations {
				add("\t" + r + v)
			}
		}
		out = append(out, under.feature(name, numberInputs...), top.feature(name+" at level 0", numberInputs...))
	}
	return out
}

// integerNames are the names of the integer types of the Single UNIX
// Specification, and s for a string.
func integerNames() Feature {
	var f file
	f.rule("0\ts\t"+head, "%s")
	for _, c := range []string{"C", "1", "S", "2", "I", "L", "4", "", "Q", "8"} {
		format := "%"
		if c == "Q" || c == "8" {
			format = "%ll"
		}
		f.rule(">4\td"+c+"\tx", format+"d")
		f.rule(">4\tu"+c+"\tx", format+"u")
		f.rule(">4\tu"+c+"&0x7\t>4", format+"x")
	}
	// A negative number that does not fit loses its high bits.
	f.rule(">4\tbyte\t-129", "%d")
	f.rule(">4\tshort\t-32769", "%d")
	return f.feature("names of integers", numberInputs...)
}

// words is data for the rules of strings.
var words = []string{
	head + "hello world\r\nline two\nline three\n",
	head + "HELLO WORLD\n",
	head + "Hello  \t World and more",
	head + "helloworld",
	head + "hello",
	head + "hell",
	head,
	head + "\x00\x01\x02hello\xe9\xff world",
	head + "   padded text   \n",
	head + "\a\b\f\n\r\t\v \\ 8\x0fx<=>!&^",
	head + "zebra zebra",
	head + strings.Repeat("ab ", 200),
	head + "\n\n\n",
	head + "a.b*c",
}

// stringFeature is each relation and each escape of a string.
func stringFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, r := range []string{"", "=", "==", "!", "<", ">", "&", "^"} {
		for _, v := range []string{"hello", "HELLO", `\0`, `\ `, "zebra", `\n`} {
			f.rule(">4\tstring\t"+r+v, "%s")
		}
	}
	f.rule(">4\tstring\tx", "%s")
	f.rule(">4\tstring\tx", "%.5s")
	f.rule(">4\tstring\tx", "%-20s")
	// The next offset is after the string, whose length the relation sets.
	for _, r := range []string{"hello", "!zebra", `>\0`, "<z", "x"} {
		f.rule(">4\tstring\t"+r, "")
		f.rule(">>&0\tstring\tx", "%s")
		f.rule(">>&1\tubyte\tx", "%u")
	}
	f.rule(`>4`+"\tstring\t"+`\a\b\f\n\r\t\v\ \\\ 8\x0f\x78\<\=\>\!\&\^`, "%s")
	f.rule(`>4`+"\tstring\t"+`\a\10\014\12\r`, "%s")
	f.rule(`>4`+"\tstring\t"+`\0\1\2h`, "%s")
	f.rule(`>4`+"\tstring\t"+`\hello`, "%s")
	f.rule(">12\tstring\t"+`\xzz`, "%s")
	return f.feature("string", words...)
}

// stringModifiers is each modifier of a string, alone and with others.
func stringModifiers() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, mod := range []string{"W", "w", "c", "C", "cC", "f", "T", "b", "t", "bt", "3", "8", "0", "5/c", "cCWT", "wf", "c/C/W", "200", "TfcC"} {
		for _, v := range []string{`hello\ world`, `HELLO\ WORLD`, "hello", "HELLO", `>\0`, `!hello\ world`, `<hello`, `a\ b`, `x`, `\ \ \ padded`, `helloworld`} {
			f.rule(">4\tstring/"+mod+"\t"+v, "%s")
		}
		f.rule(">>&0\tstring\tx", "%.8s")
	}
	return f.feature("modifiers of string", words...)
}

// searchFeature is a search with each modifier and relation.
func searchFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, mod := range []string{"100", "3", "1", "0x20", "1000", "64/s", "64/c", "64/C", "64/cC", "W/64", "64w", "64/f", "64/T", "64/b", "64/t", "c64/s"} {
		for _, v := range []string{"hello", "world", "WORLD", "line", `hello\ world`, `\n`, `\0`, "zebra"} {
			f.rule(">4\tsearch/"+mod+"\t"+v, "%s")
		}
		// libmagic prints the text that a search did not find with the
		// length of the search before it, and can read past the end of the
		// data. So these lines do not print it.
		for _, v := range []string{"!world", ">world", "<world", "&world", "^world", "x"} {
			f.rule(">4\tsearch/"+mod+"\t"+v, "")
		}
		f.rule(">4\tsearch/"+mod+"\tl", "%.6s")
		f.rule(">>&0\tstring\tx", "%.8s")
		f.rule(">>&-1\tbyte\tx", "%c")
	}
	// A search with no modifier has no range.
	f.rule(">4\tsearch\tworld", "%s")
	f.rule(">&0\tsearch/20\tworld", "%s")
	f.rule(">600\tsearch/20\tworld", "%s")
	return f.feature("search", words...)
}

// regexFeature is a regular expression with each modifier and relation.
func regexFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, mod := range []string{"", "/c", "/C", "/s", "/T", "/b", "/t", "/f", "/5", "/2l", "/1l", "/l", "/0", "/20/cs", "/4096", "/9000", "/3lcT"} {
		for _, v := range []string{
			"[a-z]+", "^line", "two$", `HE(L|X)LO`, "!world", ">world", "<world", "&world", "x", `w.{2,3}d`,
			`[[:space:]]+[[:alpha:]]*`, `\\.b\\*`, `(foo)?bar|zebra`, `[^a-z\ ]+`, `\ *padded.*`, `l{2}`, "=hello", `^$`,
		} {
			f.rule(">4\tregex"+mod+"\t"+v, "%s")
		}
		f.rule(">4\tregex"+mod+"\tl+", "%.1s")
		f.rule(">>&0\tstring\tx", "%.8s")
	}
	f.rule(">&0\tregex\tworld", "%s")
	f.rule(">600\tregex\tab", "%s")
	f.rule(">9000\tregex\tx", "%s")
	return f.feature("regex", words...)
}

// pstringFeature is a Pascal string with each form of its length.
func pstringFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, mod := range []string{"", "/B", "/H", "/h", "/L", "/l", "/J", "/HJ", "/h/J", "/LJ", "/lJ", "/c", "/T", "/HcC", "/B/W", "/B/w", "/f", "/b", "/t", "/4"} {
		for _, v := range []string{"hello", "=HELLO", "!hello", ">hello", "<hello", `>\0`, "x", "&hello"} {
			f.rule(">4\tpstring"+mod+"\t"+v, "%s")
			f.rule(">>&0\tubyte\tx", "%#x")
		}
	}
	return f.feature("pstring",
		head+"\x05hello world", head+"\x00\x05hello world", head+"\x05\x00hello world",
		head+"\x00\x00\x00\x05hello world", head+"\x05\x00\x00\x00hello world",
		head+"\x06hello world", head+"\x00\x07hello world", head+"\x07\x00hello world",
		head+"\x00\x00\x00\x09hello world", head+"\x09\x00\x00\x00hello world",
		head+"\x05HELLO world", head+"\xffhello world", head+"\xff\xffhello\r\nworld",
		head+"\xff\xff\xff\xffhello", head+"\x00", head+"\x00\x00\x00\x00", head, head+"\x05he",
		head+"\xc8"+strings.Repeat("z", 200), head+"\x7f"+strings.Repeat("y", 127), head+"\x05\x20\x68\x20\x20\x20h",
	)
}

// string16Feature is a string of 16-bit characters in both orders.
func string16Feature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, t := range []string{"lestring16", "bestring16"} {
		for _, v := range []string{"hello", "=hello", "!hello", ">hello", "<hello", `>\0`, "x", "&hello", "h"} {
			f.rule(">4\t"+t+"\t"+v, "%s")
			f.rule(">>&0\tubyte\tx", "%#x")
		}
		f.rule(">5\t"+t+"\tx", "%s")
		f.rule(">40\t"+t+"\tx", "%s")
	}
	return f.feature("16-bit strings",
		head+"h\x00e\x00l\x00l\x00o\x00", head+"\x00h\x00e\x00l\x00l\x00o", head+"h\x00e\x00l\x00l\x00o",
		head+"h\x00\x00\x4el\x00\x00\x00z\x00", head+"\x00h\x4e\x00\x00l\x00\x00", head, head+"h", head+"h\x00\r\x00\n\x00i\x00",
		head+strings.Repeat("a\x00", 200), head+strings.Repeat("\x00b", 127)+"\x00c\x00d",
	)
}

// octalFeature is a number written in octal digits.
func octalFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, v := range []string{"644", "=0755", "!644", ">644", "<644", `>\0`, "x", "&644", "9", "^7", `\ 17`, "-5", "7777777777777777777777777"} {
		f.rule(">4\toctal\t"+v, "%s")
		f.rule(">>&0\tubyte\tx", "%#x")
	}
	return f.feature("octal", head+"644 ", head+"0755\x00", head+"9", head+" 17", head+"-5", head+"7777777777777777777777777", head, head+"7")
}

// guidFeature is a GUID in both orders.
func guidFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, t := range []string{"guid", "leguid", "beguid"} {
		for _, v := range []string{
			"04030201-0605-0807-090A-0B0C0D0E0F10", "=01020304-0506-0708-090a-0b0c0d0e0f10",
			"!04030201-0605-0807-090A-0B0C0D0E0F10", ">04030201-0605-0807-090A-0B0C0D0E0F0F",
			"<04030201-0605-0807-090A-0B0C0D0E0F11", ">04030201-0605-0807-090A-0B0C0D0E0F11",
			"<04030201-0605-0807-090A-0B0C0D0E0F0F", "&04030201-0605-0807-090A-0B0C0D0E0F10", "x",
			"^04030201-0605-0807-090A-0B0C0D0E0F10",
		} {
			f.rule(">4\t"+t+"\t"+v, "%s")
			f.rule(">>&0\tubyte\tx", "%#x")
		}
	}
	id := "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
	return f.feature("guid", head+id+"z", head+id, head+id[:15], head+strings.Repeat("\xff", 17), head)
}

// derTags are the names of the DER types, by their number.
var derTags = []string{
	"eoc", "bool", "int", "bit_str", "octet_str", "null", "obj_id", "obj_desc", "ext", "real", "enum", "embed",
	"utf8_str", "rel_oid", "time", "res2", "seq", "set", "num_str", "prt_str", "t61_str", "vid_str", "ia5_str",
	"utc_time", "gen_time", "gr_str", "vis_str", "gen_str", "univ_str", "char_str", "bmp_str", "date", "tod",
	"datetime", "duration", "oid-iri", "rel-oid-iri",
}

// derFeature is each DER type, alone, with a length and with a value.
func derFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, tag := range derTags {
		f.rule(">4\tder\t"+tag, "%s")
		f.rule(">>&0\tder\tx", "%s")
		f.rule(">4\tder\t"+tag+"3", "%s")
		f.rule(">4\tder\t!"+tag, "%s")
	}
	f.rule(">4\tder\tx", "%s")
	f.rule(">4\tder\tseq", "")
	f.rule(">>&0\tder\tint1=02", "%s")
	f.rule(">>&0\tder\tint1=x", "%s")
	f.rule(">>&0\tder\tprt_str3=abc", "%s")
	f.rule(">>&0\tder\tutf8_str=abc", "%s")
	inputs := make([]string, 0, 11+len(derTags))
	inputs = append(inputs,
		head, head+"\x30", head+"\x30\x03\x02\x01\x02", head+"\x30\x05\x13\x03abc", head+"\x30\x05\x0c\x03abc",
		head+"\x30\x81\x03\x02\x01\x02", head+"\x30\x82\x00\x03\x02\x01\x02", head+"\x30\x84\xff\xff\xff\xff\x00",
		head+"\x17\x0d210102030405Z\x05\x00", head+"\x3f\x81\x01\x00", head+"\x30\x80\x02\x01\x02\x00\x00",
	)
	for tag := range derTags {
		b := []byte{byte(tag), 3, 1, 2, 3, 5, 0}
		if tag > 0x1e {
			b = append([]byte{0x1f}, b...)
		}
		inputs = append(inputs, head+string(b))
	}
	return f.feature("der", inputs...)
}

// offsetFeature is a direct offset in each base, and the type offset.
func offsetFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, off := range []string{"0", "4", "0x4", "04", "+4", "+0x5", "100", "0x7fffffff"} {
		f.rule(">"+off+"\tubyte\tx", "%u")
		f.rule(">"+off+"\toffset\tx", "%lld")
		f.rule(">>&0\toffset\tx", "%lld")
		f.rule(">>&2\tubyte\tx", "%u")
		f.rule(">>&-1\tubyte\tx", "%u")
		f.rule(">>+5\tubyte\tx", "%u")
	}
	return f.feature("offsets", words...)
}

// offsetData holds small numbers of each size and order, which the indirect
// offsets read. Each one points at a byte of the data.
var offsetData = func() []string {
	le, be := binary.LittleEndian, binary.BigEndian
	b := []byte(head)
	b = append(b, 40, 0, 0, 0)                                 // 4: a byte, and little-endian
	b = be.AppendUint32(b, 41)                                 // 8
	b = append(b, 0, 0, 42, 0)                                 // 12: middle-endian
	b = le.AppendUint64(b, 43)                                 // 16
	b = be.AppendUint64(b, 44)                                 // 24
	b = append(b, "055 0052"...)                               // 32: octal
	b = append(b, "abcdefghijklmnopqrstuvwxyz0123456789"...)   // 40
	b = append(b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)    // 76: -2
	b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe)          // -2, big-endian
	b = append(b, 0, 0, 1, 2, 2, 1, 0, 0)                      // 89: ID3 sizes
	b = append(b, []byte(strings.Repeat("0123456789", 40))...) // enough data for 512
	c := append([]byte(nil), b...)
	for i := 4; i < 32; i++ {
		c[i] ^= 0x80
	}
	return []string{string(b), string(b[:60]), string(b[:33]), string(b[:10]), string(c)}
}()

// inTypes are the letters of the types of an indirect offset.
const inTypes = "bBcCsShHlLmeEfFgGiIoqQ"

// indirectOffsets is an indirect offset with each type and operator. use is
// "" or "^", which runs the rules through a use that swaps the order of the
// bytes. sep is "." for an unsigned number and "," for a signed one.
func indirectOffsets(use, sep, at string) Feature {
	var f file
	prefix := ">"
	if use != "" {
		f.rule("0\tstring/b\t"+head, "%s")
		f.rule(">0\tuse\t"+use+"offsets", "")
		f.rule("0\tname\toffsets", "")
	} else {
		f.rule("0\tstring/b\t"+head, "%s")
	}
	for _, off := range []int{4, 8, 12, 16, 24, 32, 76, 82, 89, 93} {
		for _, c := range inTypes {
			f.rule(fmt.Sprintf("%s(%d%s%c)\tubyte\tx", prefix, off, sep, c), "%u")
			f.rule(fmt.Sprintf("%s(%d%s%c+45)\tubyte\tx", prefix, off, sep, c), "%u")
		}
		for _, op := range []string{"&0x2f", "|1", "^3", "+2", "-2", "*2", "/2", "%16", "~", "~&0x0f", "~+3", "+-2", "+0", "2"} {
			f.rule(fmt.Sprintf("%s(%d%sb%s)\tubyte\tx", prefix, off, sep, op), "%u")
			f.rule(fmt.Sprintf("%s(%d%sl%s)\tstring\tx", prefix, off, sep, op), "%.3s")
		}
		f.rule(fmt.Sprintf("%s(%d)\tubyte\tx", prefix, off), "%u")
		f.rule(fmt.Sprintf("%s(%d+1)\tubyte\tx", prefix, off), "%u")
	}
	// The octal number of an indirect offset is as long as the value of the
	// rule.
	f.rule(prefix+"(32"+sep+"o)\tstring\t!zzz", "%s")
	f.rule(prefix+"(32"+sep+"o)\tregex\t[a-z]+", "%s")
	f.rule(prefix+"(32"+sep+"o)\tsearch/9\tj", "%s")
	name := "indirect offsets " + use + sep + at
	return f.feature(name, offsetData...)
}

// nestedOffsets is an indirect offset whose operand comes from the data too,
// and each relative form of an indirect offset.
func nestedOffsets() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, c := range inTypes {
		for _, op := range []string{"+", "-", "*", "&", "|", "^", "/", "%", "~+", ""} {
			f.rule(fmt.Sprintf(">(4.%c%s(4))\tubyte\tx", c, op), "%u")
			f.rule(fmt.Sprintf(">(16,%c%s(-8))\tubyte\tx", c, op), "%u")
		}
	}
	for _, off := range []string{"(4.b+(900))", "(4.b+(-90))", "(12.b+(0))", "(4.b+())"} {
		f.rule(">"+off+"\tubyte\tx", "%u")
	}
	f.rule(">2\tubyte\tx", "%u")
	for _, off := range []string{
		"&1", "&-1", "&0", "(&1.b)", "(&1.b+3)", "&(4.b)", "&(&1.b)", "&(&1.b-3)", "(&-1.l)", "&(8.L-41)",
		"&(4.b-(4))", "(&1.b+(4))", "&(4.b-43)", "&(12.b)", "&-3", "&-4", "&(12.b-3)",
	} {
		f.rule(">>"+off+"\tubyte\tx", "%u")
		f.rule(">>>&1\tubyte\tx", "%u")
		f.rule(">>>(&0.b)\tubyte\tx", "%u")
	}
	return f.feature("nested offsets", offsetData...)
}

// endOffsets is an offset from the end of the data.
func endOffsets() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, off := range []string{"-0", "-1", "-4", "-5", "-1000"} {
		f.rule(">"+off+"\toffset\tx", "%lld")
		f.rule(">"+off+"\tubyte\tx", "%u")
		f.rule(">"+off+"\tstring\tx", "%s")
		f.rule(">>2\tubyte\tx", "%u")
		f.rule(">>+2\tubyte\tx", "%u")
		f.rule(">>&0\tubyte\tx", "%u")
		f.rule(">"+off+"\tregex\t[a-z]+", "%s")
		f.rule(">"+off+"\tsearch/9\te", "%s")
	}
	f.rule(">0\tubyte\tx", "%u")
	f.rule(">(-4.b)\tubyte\tx", "%u")
	f.rule("-0\toffset\t>8", "%lld")
	f.rule(">0\tubyte\tx", "%u")
	f.rule(">+0\tubyte\tx", "%u")
	f.rule("-2\tstring\tx", "%s")
	f.rule("-0x10\tstring\t>a", "%s")
	return f.feature("offsets from the end", append(append([]string(nil), words...), offsetData...)...)
}

// relativeOffsets is an offset after the value of each type.
func relativeOffsets() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for t := rules.Byte; t.String() != "invalid"; t++ {
		test := t.String() + "\tx"
		switch t {
		case rules.BEID3, rules.LEID3, rules.BEVarint, rules.LEVarint, rules.Name, rules.Use, rules.Indirect:
			continue
		case rules.Search:
			test = "search/50\tc"
		case rules.Regex:
			test = "regex\t[c-f]+"
		case rules.DER:
			test = "der\tx"
		}
		f.rule(">4\t"+test, "")
		f.rule(">>&0\toffset\tx", "%lld")
		f.rule(">>&0\tubyte\tx", "%u")
	}
	return f.feature("relative offsets", append(append([]string(nil), words...), offsetData...)...)
}

// useFeature is name and use, with offsets, levels and calls in calls.
func useFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	f.rule(">4\tuse\tpart", "")
	f.rule(">8\tuse\tpart", `\b`)
	f.rule(">4\tuse\t\\^part", "")
	f.rule(">(4.b)\tuse\tpart", "")
	f.rule(">2\tubyte\tx", "%u")
	f.rule(">>&1\tuse\tpart", "")
	f.rule(">4\tuse\tempty", "")
	f.rule(">>0\tubyte\tx", "%u")
	f.rule(">4\tuse\tnothing", "")
	f.rule(">>0\tubyte\tx", "%u")
	f.rule(">900\tuse\tpart", "")
	f.rule(">4\tuse\touter", "")
	f.line(">4\tuse\tpart\t\\b[%d]", f.n+1)
	f.rule("0\tname\tpart", "")
	f.rule(">0\tubyte\tx", "%u")
	f.rule(">0\tleshort\tx", "%d")
	f.rule(">>&0\tbelong\tx", "%d")
	f.rule(">(0.b)\tubyte\tx", "%u")
	f.line("0\tname\tempty\t")
	f.line(">0\tubyte\t>255\t")
	f.line("0\tname\tnothing\t")
	f.rule(">0\tubyte\t>255", "")
	f.rule("0\tname\touter", "")
	f.rule(">0\tuse\tpart", "")
	f.rule(">4\tuse\t^part", "")
	return f.feature("name and use", offsetData...)
}

// flipFeature runs each type through a use that swaps the order of the bytes,
// and through two of them.
func flipFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	f.rule(">4\tuse\t^types", "")
	f.rule(">4\tuse\ttypes", "")
	f.rule(">4\tuse\t^again", "")
	f.rule("0\tname\tagain", "")
	f.rule(">0\tuse\t^types", "")
	f.rule("0\tname\ttypes", "")
	for t := rules.Byte; t.String() != "invalid"; t++ {
		if NumberSize(t) == 0 {
			continue
		}
		f.rule(">0\t"+t.String()+"\tx", NumberFormats(t, false)[0])
		if isFloat(t) {
			f.rule(">0\t"+t.String()+"\t>1", NumberFormats(t, false)[0])
			continue
		}
		f.rule(">0\t"+t.String()+"\t5", NumberFormats(t, false)[0])
		f.rule(">0\tu"+t.String()+"&0xff\t>4", NumberFormats(t, true)[0])
	}
	for _, t := range []string{"lestring16", "bestring16", "guid", "leguid", "beguid"} {
		f.rule(">0\t"+t+"\tx", "%s")
	}
	return f.feature("use with ^", numberInputs...)
}

// indirectFeature runs the rules again at an offset.
func indirectFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	f.rule(">4\tindirect\tx", "%u")
	f.rule(">>&1\tubyte\tx", "%u")
	f.rule(">5\tindirect/r\tx", "%x")
	f.rule(">(6.b)\tindirect\tx", "")
	f.line(">8\tindirect\tx\t")
	f.line(">0\tindirect\tx\tat zero")
	f.rule(">900\tindirect\tx", "")
	f.rule(">4\tuse\tdeep", "")
	f.rule("0\tname\tdeep", "")
	f.rule(">2\tindirect/r\tx", "")
	f.rule(">2\tindirect\tx", "")
	f.rule("0\tstring/b\tINNER", "%s")
	f.line("!:mime\tapplication/x-inner")
	f.rule(">5\tubyte\tx", "%u")
	f.rule("0\tstring/b\tQUIET", "")
	f.line("0\tstring/b\tNODESC\t")
	f.line("1\tindirect\tx\tnested ")
	return f.feature("indirect", head+"INNER\x01\x02", head+"\x00INNER\x01\x02", head+"\x00\x00\x08\x00INNER\x01",
		head+"\x00\x00INNER", head+head+"INNER\x07", head+"QUIET", head+"NODESC", head+"other", head, "zINNER\x05", "zzzINNER")
}

// defaultFeature is default and clear at several levels.
func defaultFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, v := range []string{"h", "H", "z"} {
		f.rule(">4\tclear\tx", "")
		f.rule(">4\tstring\t"+v, "%s")
		f.rule(">>5\tstring\te", "%s")
		f.rule(">>5\tdefault\tx", "")
		f.rule(">>>5\tubyte\tx", "%u")
		f.rule(">4\tdefault\tx", "")
		f.rule(">>4\tubyte\tx", "%u")
		f.line(">4\tdefault\tx\t")
		f.rule(">>4\tubyte\tx", "%u")
		f.rule(">4\tclear\tx", "")
		f.rule(">4\tdefault\tx", "")
	}
	f.rule("0\tdefault\tx", "")
	f.rule(">0\tubyte\tx", "%u")
	f.rule("0\tclear\tx", "")
	return f.feature("default and clear", append([]string{"other", "zz"}, words...)...)
}

// annotations is each line that starts with !:, on a rule and on a
// continuation.
func annotations() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	f.line("!:strength + 10")
	f.rule(">4\tstring\thello", "")
	f.line("!:mime\ttext/x-hello")
	f.line("!:apple\tABCDefgh")
	f.line("!:ext\thel/lo")
	f.rule(">4\tstring\tHELLO", "")
	f.line("!:mime application/x-${x?exec:plain}")
	f.line("!:apple    A!+-./?b")
	f.line("!:ext a,b/c-d_e$f&g~h.i@j?k!l+m")
	// libmagic cuts an annotation that is too long.
	f.rule(">4\tstring\tHello", "")
	f.line("!:mime\ttext/%s", strings.Repeat("a", 90))
	f.line("!:apple\tTOOLONGNAME")
	f.line("!:ext\t%s", strings.Repeat("b", 130))
	return f.feature("annotations of a continuation", words...)
}

// strengths is each operator of !:strength, on rules that all match.
func strengths() Feature {
	var f file
	for i, s := range []string{"+ 10", "- 10", "* 2", "/ 2", "+0x20", "*0", "- 255", "+ 255", "  -  5  ", ""} {
		f.rule("0\tstring\t"+head, "%s")
		if s != "" {
			f.line("!:strength %s", s)
		}
		f.line("!:mime\tapplication/x-strength-%d", i)
		f.line("!:apple\tSTRENGT%d", i)
		f.line("!:ext\ts%d", i)
	}
	// The strength of each type comes from its size or its value.
	for t := rules.Byte; t.String() != "invalid"; t++ {
		if NumberSize(t) == 0 || t == rules.Offset {
			continue
		}
		for _, v := range []string{"x", "!5", ">1", "<9", "&1", "^1"} {
			if isFloat(t) && (v[0] == '&' || v[0] == '^') {
				continue
			}
			f.rule("4\t"+t.String()+"\t"+v, "")
		}
	}
	for _, v := range []string{
		"string\thello", "string\t!hello", "pstring/H\thello", "search/20\thello", "search/20\thellohellohello",
		"regex\thel*o", "regex\t[a-z]+", `regex	a\\.b`, "regex\th{1,3}", "regex\t.*", "lestring16\thello", "octal\t644",
		"guid\tx", "der\tseq", "default\tx", "clear\tx", "offset\tx", "regex\t(hello|world)",
	} {
		f.rule("4\t"+v, "")
	}
	// The lines are equal but for their number.
	f.line("0\tstring\t" + head + "\tequal")
	f.line("0\tstring\t" + head + "\tequal")
	f.line("0\tstring\t" + head + "\t")
	return f.feature("strength", append([]string{head + "\x05\x00\x00\x00\x00\x00\x00\x05"}, words...)...)
}

// descriptions is each form of a description.
func descriptions() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	f.line(`>4	ubyte	x	\b[%d], no space %%u`, f.n+1)
	f.line(">4\tubyte\tx\t\b, a real backspace")
	f.line(`>4	ubyte	x	\ta tab and \\ are text`)
	f.line(">4\tubyte\tx\t%s", strings.Repeat("too long ", 12))
	f.line(">4\tubyte\tx")
	f.line(">4\tubyte\tx    spaces    inside   ")
	f.line(">4\tubyte\tx\t${x?executable:not executable}")
	f.line(">4\tubyte\tx\t${x?bad")
	f.line(">4\tubyte\tx\t${y?a:b}")
	f.line(">4\tubyte\tx\tcaf\xc3\xa9")
	f.line(">4\tstring\tx\t%%.3s")
	f.line(">4\tdefault\tx\tdefault")
	return f.feature("descriptions", words...)
}

// testKinds is the choice between a rule for text and one for binary data.
func testKinds() Feature {
	var f file
	for _, v := range []string{
		"string\t" + head, "string/t\t" + head, "string/b\t" + head, "string/bt\t" + head,
		"search/9\t" + head, "search/9/t\t" + head, "search/9/b\t" + head, `search/9	T\x01`, "search/9\tT\xc3\xa9",
		"regex\tF[A-Z]+", "regex/t\tF[A-Z]+", "regex/b\tF[A-Z]+", "pstring\tx", "pstring/t\tx", "lestring16/\tx",
		"ubyte\tx", "default\tx",
	} {
		if v == "lestring16/\tx" {
			continue
		}
		f.rule("0\t"+v, "")
	}
	return f.feature("text and binary", append([]string{head + "\x01\x02", head + "\xc3\xa9", "\x00" + head + "\x01"}, words...)...)
}

// unsetFeature has a search whose offset cannot be read, before any other
// search. It has no text to print.
func unsetFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	f.rule(">(100.l)\tsearch/4\t!AB", "")
	f.rule(">(100.l)\tregex\t!AB", "")
	f.rule(">4\tubyte\tx", "%u")
	return f.feature("search without an offset", words...)
}

// rangeFeature has numbers that do not fit in a float. libmagic then reads
// the text of the number again, as the start of the description.
func rangeFeature() Feature {
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	for _, t := range []string{"float", "double", "bedouble"} {
		for _, v := range []string{"1e400", "<1e400", ">-1e400", "<1e-400", ">-1e-400", "0x1p-2000", "<0e-400", "<0.0e400"} {
			f.rule(">4\t"+t+"\t"+v, "%g")
		}
	}
	return f.feature("numbers out of range", numberInputs...)
}

// faults are rules that stop a detection with an error, a file for each.
func faults() []Feature {
	var out []Feature
	for _, r := range []string{
		"byte/256\tx", "short%0x10000\tx", "ulong/0x100000000\tx", "long/-1\tx", "lequad%-1\tx", "long/0\tx",
		"float\t&1", "befloat\t^1", "double\t&1", "ledouble\t^1", "float/0x100000000\tx",
		"beid3\tx", "leid3\t>1", "bevarint\tx", "levarint\t1",
		"use\tmissing", "use\t^missing", "use\tloop", "use\t^loop", "indirect/r\tx",
		"float\tx\t%G", "use\tx",
	} {
		var f file
		f.rule("0\tstring/b\t"+head, "%s")
		f.rule(">4\t"+r, "")
		f.rule(">4\tubyte\tx", "%u")
		f.rule("0\tname\tloop", "")
		f.rule(">0\tuse\tloop", "")
		out = append(out, f.feature("fault of "+strings.ReplaceAll(r, "\t", " "),
			head+"\x00\x00\x00\x80\x00\x00\x00\x00", head+"\x00\x00\x00\x00\x00\x00\x00\x80", head+"\x05\x00\x00\x00\x05\x00\x00\x00",
			head+strings.Repeat(head, 60)))
	}
	var twice file
	twice.rule("0\tstring/b\t"+head, "%s")
	twice.rule(">4\tuse\tpart", "")
	twice.rule("0\tname\tpart", "")
	twice.rule("0\tname\tpart", "")
	out = append(out, twice.feature("two rules of one name", head))
	var f file
	f.rule("0\tstring/b\t"+head, "%s")
	f.rule(">4\tuse\tend", "")
	f.rule("0\tname\tend", "")
	f.rule(">-1\tubyte\tx", "%u")
	return append(out, f.feature("fault of an offset from the end in a use", words...))
}

// Refused returns rules that file refuses. Each one goes after a rule that
// file accepts.
func Refused() []string {
	return []string{
		// The offset.
		"x byte x",
		">x byte x",
		"&0 byte x",
		"(&0.b) byte x",
		"&(0.b) byte x",
		">(4.z) byte x",
		">(4.b+3 byte x",
		">(4.b+(3) byte x",
		">(4.b+x) byte x",
		">- byte x",
		// The type.
		">4 bite x",
		">4 d3 x",
		">4 d11 x",
		">4 uZ x",
		">4 invalid x",
		">4 name part",
		">4",
		// The operator and the modifiers.
		">4 string&3 x",
		">4 string/Z x",
		">4 string/B x",
		">4 string/l x",
		">4 string/J x",
		">4 string/s x",
		">4 pstring/s x",
		">4 lestring16/c x",
		">4 search/c x",
		">4 search/0 x",
		">4 regex/W x",
		">4 regex/w x",
		">4 regex/B x",
		">4 indirect/z x",
		">4 indirect&3 x",
		">4 string/",
		// The relation and the value.
		">4 byte >=1",
		">4 byte <=1",
		">4 byte",
		">4 byte =",
		">4 byte z",
		">4 byte 256",
		">4 ubyte 0x100",
		">4 short 65536",
		">4 long 0x100000000",
		">4 default 0",
		">4 clear 0",
		">4 guid 0",
		">4 guid 04030201-0605-0807-090A-0B0C0D0E0FZZ",
		">4 guid 04030201-0605-0807-090A0B0C0D0E0F10",
		">4 string " + strings.Repeat("a", 128),
		">4 pstring/L " + strings.Repeat("a", 126),
		// The description.
		">4 byte x %",
		">4 byte x %s",
		">4 byte x %lld",
		">4 byte x %d %d",
		">4 byte x %123456d",
		">4 byte x %1025d",
		">4 byte x 100% sure",
		">4 short x %c",
		">4 quad x %d",
		">4 string x %d",
		">4 float x %d",
		">4 double x %s",
		">4 date x %d",
		">4 use part %s",
		">4 default x %d",
		">4 clear x %d",
		// The annotations.
		"!:color red",
		"!:mime text/x-one\n!:mime text/x-two",
		"!:mime",
		"!:mime ()",
		"!:apple ()",
		"!:apple ABCDefgh\n!:apple ABCDefgh",
		"!:ext *",
		"!:ext a\n!:ext b",
		"!:strength 10",
		"!:strength + 256",
		"!:strength + 1x",
		"!:strength / 0",
		"!:strength + 1\n!:strength + 1",
		"0 name part\n!:strength + 1",
		">4 byte x\n!:mime text/x-no-description",
	}
}

// RefusedAlone returns rules that file refuses because no rule is open.
func RefusedAlone() []string {
	return []string{">0 byte x", "!:mime text/plain", "!:strength + 1", "!:ext a", "!:apple ABCDefgh"}
}
