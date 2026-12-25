package diff

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/xo/magic/internal/engine"
	"github.com/xo/magic/internal/rules"
	"github.com/xo/magic/test/oracle"
	testrules "github.com/xo/magic/test/rules"
)

// featureMark is what the description of a line of a feature starts with.
var featureMark = regexp.MustCompile(`\[(\d+)`)

// TestFeaturesMatchTheOracle runs the rules of each feature of the rule format
// on their data, with libmagic and with the port (docs/PLAN.md, the testing
// plan). Then it checks that each feature of featureKeys had a line that
// matched.
func TestFeaturesMatchTheOracle(t *testing.T) {
	t.Parallel()
	o := oracle.Open(t)
	dir := t.TempDir()
	seen := map[string]bool{}
	var asked, diffs int
	for i, f := range testrules.Features() {
		name := "feature" + strconv.Itoa(i)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(f.Rules), 0o600); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		db, err := rules.Compile([]rules.File{{Name: name, Data: []byte(f.Rules)}})
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", f.Name, err)
			continue
		}
		e := newEngine(t, db)
		matched := map[uint32]bool{}
		for _, in := range f.Inputs {
			for k, out := range portOutputs {
				if out.port&engine.Compress != 0 || i%len(portOutputs) != k && k > 1 {
					// Two outputs run on each feature, and each of the rest
					// on some of them.
					continue
				}
				want, err := o.Ask(oracle.Question{Op: "buffer", Flags: out.oracle, Data: in, Magic: path})
				if err != nil {
					t.Fatalf("%s: expected no error, got: %v", f.Name, err)
				}
				got, gerr := e.Buffer(in, out.port)
				asked++
				if d := compare(want, got, gerr); d != "" {
					if diffs++; diffs <= 40 {
						t.Errorf("%s, %.40q, %s: %s", f.Name, in, out.name, shortDiff(want.Text, got, d))
					}
				}
				for _, m := range featureMark.FindAllStringSubmatch(want.Text, -1) {
					if n, err := strconv.ParseUint(m[1], 10, 32); err == nil {
						matched[uint32(n)] = true
					}
				}
			}
		}
		for s := range db.Sets {
			for _, g := range db.Sets[s] {
				for j := range g {
					if matched[g[j].Lineno] {
						for _, k := range keysOf(&g[j]) {
							seen[k] = true
						}
					}
				}
			}
		}
	}
	t.Logf("%d questions, %d differ", asked, diffs)
	var missing []string
	for _, k := range featureKeys() {
		if !seen[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		t.Errorf("expected a line that matches for each feature, got none for %d: %q", len(missing), missing)
	}
}

// operators are the names of the operators of a mask and of an indirect
// offset, by their number.
var operators = [...]string{"&", "|", "^", "+", "-", "*", "/", "%"}

// stringFlags are the modifiers of a string, by their bit.
var stringFlags = []struct {
	bit  uint32
	name string
}{
	{rules.StrCompactWhitespace, "W"}, {rules.StrCompactOptionalWhitespace, "w"}, {rules.StrIgnoreLowercase, "c"},
	{rules.StrIgnoreUppercase, "C"}, {rules.RegexOffsetStart, "s"}, {rules.StrTextTest, "t"}, {rules.StrBinTest, "b"},
	{rules.PString1LE, "B"}, {rules.PString2BE, "H"}, {rules.PString2LE, "h"}, {rules.PString4BE, "L"},
	{rules.PString4LE, "l"}, {rules.PStringLengthIncludesItself, "J"}, {rules.StrTrim, "T"}, {rules.StrFullWord, "f"},
}

// entryFlags are the flags of a line, by their bit.
var entryFlags = []struct {
	bit  rules.Flag
	name string
}{
	{rules.FlagIndir, "(...)"}, {rules.FlagOffAdd, "&"}, {rules.FlagIndirOffAdd, "&(...)"}, {rules.FlagUnsigned, "u"},
	{rules.FlagNoSpace, `\b`}, {rules.FlagBinTest, "a rule for binary data"}, {rules.FlagTextTest, "a rule for text"},
	{rules.FlagOffNegative, "an offset from the end"}, {rules.FlagOffPositive, "+"},
}

// keysOf returns the features that the line e uses.
func keysOf(e *rules.Entry) []string {
	typ := e.Type.String()
	out := []string{typ, typ + " " + string(e.Reln)}
	for _, f := range entryFlags {
		if e.Flag&f.bit != 0 {
			out = append(out, "flag "+f.name)
		}
	}
	switch {
	case e.Type == rules.Indirect:
		if e.StrFlags()&rules.IndirectRelative != 0 {
			out = append(out, typ+"/r")
		}
	case e.Type.IsString():
		for _, f := range stringFlags {
			if e.StrFlags()&f.bit != 0 {
				out = append(out, typ+"/"+f.name)
			}
		}
		if e.StrRange() != 0 {
			out = append(out, typ+"/number")
		}
	default:
		if e.Flag&rules.FlagUnsigned != 0 {
			out = append(out, "u"+typ, "u"+typ+" "+string(e.Reln))
		}
		if e.Mask != 0 {
			out = append(out, typ+operators[e.MaskOp&rules.OpMask])
		}
		if e.MaskOp&rules.OpInverse != 0 {
			out = append(out, typ+"~")
		}
	}
	if e.Flag&rules.FlagIndir != 0 {
		out = append(out, "offset ."+e.InType.String())
		if e.InOffset != 0 || e.InOp&rules.OpIndirect != 0 {
			out = append(out, "offset "+operators[e.InOp&rules.OpMask])
		}
		for _, f := range []struct {
			bit  uint8
			name string
		}{{rules.OpSigned, ","}, {rules.OpInverse, "~"}, {rules.OpIndirect, "(...(...))"}} {
			if e.InOp&f.bit != 0 {
				out = append(out, "offset "+f.name)
			}
		}
	}
	if e.Type == rules.Name {
		// A use prints nothing, and the rule of a name runs only by a use.
		out = append(out, "use =")
	}
	if e.FactorOp != 0 {
		out = append(out, "strength "+string(e.FactorOp))
	}
	return out
}

// featureKeys returns every feature that a line that matches can use, in the
// form of keysOf.
func featureKeys() []string {
	var out []string
	for t := rules.Byte; t.String() != "invalid"; t++ {
		name := t.String()
		relations := "=!<>&^x"
		if t == rules.Search || t == rules.Regex {
			// Their value is 0 when they found something, and 1 when not.
			relations = "=!>&x"
		} else if t.IsString() || t == rules.GUID || t == rules.LEGUID || t == rules.BEGUID {
			// The value of a string is 0 when it is equal, and "^" compares
			// bits with the bits of 0, so it never matches.
			relations = "=!<>&x"
		}
		var modifiers string
		ops := true
		switch t {
		case rules.BEID3, rules.LEID3, rules.BEVarint, rules.LEVarint:
			// libmagic cannot read them. The rules of faults show the error.
			continue
		case rules.Float, rules.BEFloat, rules.LEFloat, rules.Double, rules.BEDouble, rules.LEDouble:
			relations = "=!<>x"
			ops = false
			out = append(out, name+"+", name+"-", name+"*", name+"/")
		case rules.String:
			modifiers, ops = "WwcCbtTf", false
		case rules.PString:
			modifiers, ops = "WwcCbtTfBHhLlJ", false
		case rules.Search:
			modifiers, ops = "WwcCbtTfs", false
		case rules.Regex:
			modifiers, ops = "cCbtTsl", false
		case rules.BEString16, rules.LEString16, rules.GUID, rules.LEGUID, rules.BEGUID, rules.Octal:
			ops = false
		case rules.DER:
			// The relation of a DER type means nothing, and "x" has no type to
			// compare.
			relations, ops = "=!", false
		case rules.Default, rules.Clear, rules.Indirect:
			relations, ops = "x", false
		case rules.Name, rules.Use:
			relations, ops = "=", false
		}
		for _, r := range relations {
			out = append(out, name+" "+string(r))
		}
		for _, m := range modifiers {
			out = append(out, name+"/"+string(m))
		}
		if modifiers != "" {
			out = append(out, name+"/number")
		}
		if ops {
			for _, r := range relations {
				out = append(out, "u"+name+" "+string(r))
			}
			for _, op := range operators {
				out = append(out, name+op)
			}
			out = append(out, name+"~")
		}
	}
	for _, f := range entryFlags {
		out = append(out, "flag "+f.name)
	}
	for _, t := range []rules.Type{
		rules.Byte, rules.Long, rules.LEShort, rules.BEShort, rules.LELong, rules.BELong, rules.MELong, rules.LEID3, rules.BEID3,
		rules.LEQuad, rules.BEQuad, rules.Octal,
	} {
		out = append(out, "offset ."+t.String())
	}
	for _, op := range operators {
		out = append(out, "offset "+op)
	}
	out = append(out, "offset ,", "offset ~", "offset (...(...))", "indirect/r", "strength +", "strength -", "strength *", "strength /")
	slices.Sort(out)
	return slices.Compact(out)
}

// shortDiff names the first result that only one of two answers holds, or
// returns full.
func shortDiff(want, got, full string) string {
	w, g := strings.Split(want, "["), strings.Split(got, "[")
	for i := 1; i < min(len(w), len(g)); i++ {
		if w[i] != g[i] {
			return fmt.Sprintf("expected %q, got: %q", "["+w[i], "["+g[i])
		}
	}
	return full
}
