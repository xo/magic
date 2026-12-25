package diff

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/xo/magic/internal/rules"
	"github.com/xo/magic/test/oracle"
	testrules "github.com/xo/magic/test/rules"
)

// randomRules is how many files of rules TestRandomRulesMatchTheOracle makes.
// The variable MAGIC_RANDOM_RULES changes it, and MAGIC_RANDOM_SEED the seed.
const randomRules = 400

// TestRandomRulesMatchTheOracle makes files of random rules from the parts of
// the rule format, and compares the answers of libmagic and of the port.
// TestFeaturesMatchTheOracle runs each part alone. This test finds what
// depends on the lines before, such as the level, the offset and the value
// that a line leaves for the next one.
func TestRandomRulesMatchTheOracle(t *testing.T) {
	t.Parallel()
	o := oracle.Open(t)
	number := func(name string, n uint64) uint64 {
		s := os.Getenv(name)
		if s == "" {
			return n
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("expected a number in %s, got: %v", name, err)
		}
		return v
	}
	seed, count := number("MAGIC_RANDOM_SEED", 1), number("MAGIC_RANDOM_RULES", randomRules)
	dir := t.TempDir()
	var asked, refused, faults, diffs, known int
	for i := range count {
		r := &ruleMaker{Rand: rand.New(rand.NewPCG(seed, i))}
		text := r.file()
		path := filepath.Join(dir, "random"+strconv.FormatUint(i, 10))
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		db, err := rules.Compile([]rules.File{{Name: filepath.Base(path), Data: []byte(text)}})
		if err != nil {
			refused++
			want, aerr := o.Ask(oracle.Question{Op: "buffer", Data: []byte("data"), Magic: path})
			if aerr != nil {
				t.Fatalf("expected no error, got: %v", aerr)
			}
			if !strings.Contains(want.Err, "magic_load") {
				t.Errorf("seed %d, file %d: expected rules that libmagic accepts, got the error: %v", seed, i, err)
			}
			continue
		}
		e := newEngine(t, db)
		for q := range 12 {
			in := r.data()
			out := portOutputs[r.IntN(9)]
			if r.IntN(2) == 0 {
				out = portOutputs[r.IntN(2)]
			}
			// libmagic keeps the length that a search found for the next
			// question, and the port keeps nothing. The oracle has a cookie
			// for each path of the rules, so another path gives a new cookie.
			fresh := dir + strings.Repeat("/.", q+1) + "/" + filepath.Base(path)
			want, err := o.Ask(oracle.Question{Op: "buffer", Flags: out.oracle, Data: in, Magic: fresh})
			if err != nil {
				t.Fatalf("seed %d, file %d: expected no error, got: %v\n%s", seed, i, err, text)
			}
			got, gerr := e.Buffer(in, out.port)
			asked++
			if want.Err != "" {
				faults++
			}
			d := compare(want, got, gerr)
			if d == "" {
				continue
			}
			if got == "" && gerr == nil && want.Err == noText {
				// A rule matched and printed nothing. magic_buffer returns
				// NULL with no error, and the port an empty text.
				known++
				continue
			}
			if diffs++; diffs <= 10 {
				t.Errorf("seed %d, file %d, %q, %s: %s\n%s", seed, i, in, out.name, shortDiff(want.Text, got, d), text)
			}
		}
	}
	t.Logf("%d files, %d refused, %d questions, %d answers are errors, %d differ, %d for a known reason", count, refused, asked, faults, diffs, known)
}

// ruleMaker makes random rules and data.
type ruleMaker struct{ *rand.Rand }

// pick returns one of its arguments.
func pick[T any](r *ruleMaker, from ...T) T { return from[r.IntN(len(from))] }

// file returns a file of rules, with two names that the rules use.
func (r *ruleMaker) file() string {
	var sb strings.Builder
	n := 0
	rule := func(top string, lines int) {
		if top != "" {
			n++
			sb.WriteString(top + "\n")
		}
		level := 1
		for range lines {
			n++
			level = 1 + r.IntN(level+1)
			fmt.Fprintf(&sb, "%s%s\n", strings.Repeat(">", level), r.rule(n))
		}
	}
	for range 1 + r.IntN(3) {
		n++
		sb.WriteString(strconv.Itoa(r.IntN(6)) + "\t" + r.test(n) + "\n")
		if r.IntN(3) == 0 {
			n++
			fmt.Fprintf(&sb, "!:strength %s %d\n", pick(r, "+", "-", "*", "/"), 1+r.IntN(90))
		}
		if r.IntN(3) == 0 {
			fmt.Fprintf(&sb, "!:mime\ttext/x-%d\n", n)
			n++
		}
		rule("", 3+r.IntN(12))
	}
	n++
	rule(fmt.Sprintf("0\tname\tone\t[%d]", n), 1+r.IntN(6))
	n++
	rule("0\tname\ttwo\t", 1+r.IntN(6))
	return sb.String()
}

// rule returns a line of a continuation, without its level.
func (r *ruleMaker) rule(n int) string { return r.offset() + "\t" + r.test(n) }

// small returns a small number, which can be the offset of a byte.
func (r *ruleMaker) small() string { return strconv.Itoa(r.IntN(24)) }

func (r *ruleMaker) offset() string {
	switch r.IntN(10) {
	case 0, 1, 2:
		return r.small()
	case 3, 4:
		return "&" + pick(r, "", "", "-") + strconv.Itoa(r.IntN(6))
	case 5:
		return pick(r, "+", "-") + r.small()
	}
	op := pick(r, "", "", "+", "-", "*", "/", "%", "&", "|", "^", "~", "~+")
	if op != "" {
		if r.IntN(4) == 0 {
			op += "(" + pick(r, "", "-") + r.small() + ")"
		} else if op != "~" {
			op += strconv.Itoa(1 + r.IntN(20))
		}
	}
	typ := pick(r, "b", "s", "S", "l", "L", "m", "i", "I", "q", "Q", "o", "c", "h", "H")
	return pick(r, "", "", "&") + "(" + pick(r, "", "", "&", "&-") + r.small() + pick(r, ".", ".", ",") + typ + op + ")"
}

// values are the values of strings.
var values = []string{"ab", "AB", "b", "a b", `\0`, "hello", "1", `\ `, "a b", "\\n", "zz", "17", "05"}

// value returns a value of a string, as a rule writes it.
func (r *ruleMaker) value() string { return strings.ReplaceAll(pick(r, values...), "a b", `a\ b`) }

// test returns the type, the relation, the value and the description of a
// line.
func (r *ruleMaker) test(n int) string {
	mark := func(value string) string {
		if r.IntN(8) == 0 {
			return "\t"
		}
		return "\t" + pick(r, "", "", `\b`) + "[" + strconv.Itoa(n) + value + "]"
	}
	relation := pick(r, "", "=", "!", "<", ">", "&", "^")
	found := "=%s"
	if relation != "" && relation != "=" {
		// libmagic prints the text that a search did not find with the length
		// of the search before it, and reads past the end of the data.
		found = ""
	}
	modifiers := func(from ...string) string {
		var out string
		for range r.IntN(3) {
			out += "/" + pick(r, from...)
		}
		return out
	}
	number := func() string { return pick(r, "0", "1", "5", "0x61", "97", "-1", "0x80", "-128", "255", "100", "8") }
	switch r.IntN(20) {
	case 0, 1:
		return "string" + modifiers("c", "C", "W", "w", "T", "f", "b", "t", "3", "9") + "\t" + r.stringTest(relation) + mark("=%s")
	case 2:
		return "pstring" + modifiers("B", "H", "h", "L", "l", "J", "c", "T", "W") + "\t" + r.stringTest(relation) + mark("=%s")
	case 3, 4:
		return "search/" + strconv.Itoa(1+r.IntN(40)) + modifiers("c", "C", "W", "w", "T", "f", "s", "b", "t") + "\t" + relation + r.value() + mark(found)
	case 5:
		return "regex" + modifiers("c", "s", "T", "l", "1", "4", "20", "2l") + "\t" + relation +
			pick(r, "[a-z]+", "^a", "b$", "a.*b", "(a|ab)c?", "x*", "[[:digit:]]{2}", `[^\ ]+`, "l+o?") + mark(found)
	case 6:
		return pick(r, "lestring16", "bestring16") + "\t" + r.stringTest(relation) + mark("=%s")
	case 7:
		return "octal\t" + r.stringTest(relation) + mark("=%s")
	case 8:
		return pick(r, "guid", "leguid", "beguid") + "\tx" + mark("=%s")
	case 9:
		return "use\t" + pick(r, "one", "two", "^one", "^two") + mark("")
	case 10:
		return pick(r, "default", "clear") + "\tx" + mark("")
	case 11:
		if r.IntN(3) == 0 {
			return "indirect" + pick(r, "", "/r") + "\tx" + mark("")
		}
		return "der\t" + pick(r, "seq", "int", "int1", "prt_str", "seq3", "bool") + mark("=%s")
	}
	typ := rules.Type(1 + r.IntN(int(rules.Octal)))
	for testrules.NumberSize(typ) == 0 {
		typ = rules.Type(1 + r.IntN(int(rules.Octal)))
	}
	unsigned := r.IntN(2) == 0
	name := typ.String()
	formats := testrules.NumberFormats(typ, unsigned)
	if unsigned {
		name = "u" + name
	}
	if op := pick(r, "", "", "", "+", "-", "*", "/", "%", "&", "|", "^", "~", "~&"); op == "~" {
		name += op
	} else if op != "" {
		name += op + number()
	}
	if r.IntN(3) == 0 {
		return name + "\tx" + mark("="+pick(r, formats...))
	}
	if testrules.NumberSize(typ) == 1 && unsigned || typ == rules.Byte {
		return name + "\t" + relation + pick(r, "0", "1", "5", "97", "0x61") + mark("="+pick(r, formats...))
	}
	return name + "\t" + relation + number() + mark("="+pick(r, formats...))
}

// stringTest returns the relation and the value of a string.
func (r *ruleMaker) stringTest(relation string) string {
	if r.IntN(3) == 0 {
		return "x"
	}
	return relation + r.value()
}

// data returns random data: numbers that are offsets of the data, words and
// random bytes.
func (r *ruleMaker) data() []byte {
	var b []byte
	for range r.IntN(12) {
		switch r.IntN(8) {
		case 0:
			b = append(b, byte(r.IntN(24)))
		case 1:
			b = binary.BigEndian.AppendUint16(b, uint16(r.IntN(24)))
		case 2:
			b = binary.LittleEndian.AppendUint32(b, uint32(r.IntN(24)))
		case 3:
			b = binary.BigEndian.AppendUint64(b, r.Uint64()>>r.IntN(64))
		case 4:
			b = append(b, byte(r.IntN(256)))
		case 5:
			b = append(b, pick(r, "\x30\x03\x02\x01\x05", "\x13\x02ab", " \t", "\r\n", "\n", "a\x00b\x00", "\x00a\x00b", "0017 ")...)
		default:
			b = append(b, strings.ReplaceAll(pick(r, values...), `\`, "")...)
		}
	}
	return b
}
