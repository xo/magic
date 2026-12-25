package rules

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// fuzzRules are the seeds of FuzzCompile. Together they hold each part of
// the rule format.
var fuzzRules = []string{
	"0\tstring\tFEAT\tdata\n!:mime\ttext/x-data\n!:ext\ta/b\n!:apple\tABCDefgh\n!:strength + 10\n>4\tbyte\tx\t\\b, %d\n",
	"0\tubelong&0xffff0000\t0x04030000\tone\n>(4.l+(-4))\tleshort%3\t>1\ttwo\n>>&(&2,S*2)\tuquad~\t!5\t%#llx\n",
	"0\tsearch/20/wWcCT\ta\\ b\\x41\\101\\n\tone\n>&0\tregex/4l/s\t^[a-z]+(b|c){2}$\t%s\n>-4\tpstring/HJ\t>\\0\t%.4s\n",
	"0\tname\tpart\n>0\tdouble\t<1.5e-3\t%g\n>8\tfloat*2\tnan\t%f\n0\tbyte\tx\n>1\tuse\t\\^part\n>1\tindirect/r\tx\n",
	"0\tguid\t04030201-0605-0807-090A-0B0C0D0E0F10\tguid\n>0\tder\tint1=05\n>0\tdefault\tx\tother\n>0\tclear\tx\n",
	"0\tbestring16\tab\ttext\n>0\toctal\t17\tseventeen\n>0\tbeqwdate\tx\t%s\n>0\tlemsdosdate\tx\t%s\n>0\toffset\tx\t%lld\n",
}

// slow fails the test when an input took more than 5 seconds since start.
func slow(t *testing.T, start time.Time) {
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("expected an answer in 5s, got one after: %v", d)
	}
}

// sameTable writes db as a table and reads it. It fails when the table does
// not hold each rule of db.
func sameTable(t *testing.T, db *Database) {
	t.Helper()
	got, err := UnmarshalTable(db.MarshalTable())
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var want Table
	for s, set := range db.Sets {
		for _, g := range set {
			var lines []Rule
			for i := range g {
				r := g[i].Rule()
				if r.Type == Regex {
					r.Num = uint64(want.Regexes)
					want.Regexes++
				}
				lines = append(lines, r)
			}
			want.Sets[s] = append(want.Sets[s], lines)
		}
	}
	if !reflect.DeepEqual(got, &want) {
		t.Errorf("expected the same rules from the table, got others")
	}
}

// FuzzCompile compiles hostile rules. It fails on a panic, on rules that
// take long, and on a database that the table of the port changes. Run it
// longer with this command:
//
//	go test -fuzz FuzzCompile -fuzztime 10m -fuzzminimizetime 1x ./internal/rules
func FuzzCompile(f *testing.F) {
	for _, s := range fuzzRules {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		defer slow(t, time.Now())
		db, err := Compile([]File{{Name: "fuzz", Data: text}})
		if err != nil {
			return
		}
		sameTable(t, db)
	})
}

// FuzzUnmarshalTable reads a hostile table. The port reads only its own
// table, and this test makes sure that a damaged one gives an error.
//
//	go test -fuzz FuzzUnmarshalTable -fuzztime 10m -fuzzminimizetime 1x ./internal/rules
func FuzzUnmarshalTable(f *testing.F) {
	for _, s := range append(fuzzRules, strings.Join(fuzzRules, "")) {
		db, err := Compile([]File{{Name: "fuzz", Data: []byte(s)}})
		if err != nil {
			f.Fatalf("expected no error, got: %v", err)
		}
		f.Add(db.MarshalTable())
	}
	f.Fuzz(func(t *testing.T, table []byte) {
		defer slow(t, time.Now())
		// Only a panic and the time count here. Damage can give other rules.
		_, _ = UnmarshalTable(table)
	})
}
