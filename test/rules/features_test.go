package rules

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xo/magic/internal/rules"
	"github.com/xo/magic/test/oracle"
)

// compileWithFile compiles text with "file -C" of the oracle, and returns
// magic.mgc, or nil and what file printed when it refuses the rules.
func compileWithFile(t *testing.T, text string) ([]byte, string) {
	t.Helper()
	exe := filepath.Join(oracle.Dir(), "root", "bin", "file")
	if _, err := os.Stat(exe); err != nil {
		t.Skipf("the oracle is not built. Run test/oracle/build.sh: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "feature"), []byte(text), 0o600); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	cmd := exec.Command(exe, "-C", "-m", "feature")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, string(out)
	}
	mgc, err := os.ReadFile(filepath.Join(dir, "feature.mgc"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return mgc, string(out)
}

// TestFeaturesMatchFile compiles the rules of each feature with file and with
// the port, which must give the same entries in the same order.
func TestFeaturesMatchFile(t *testing.T) {
	t.Parallel()
	var entries int
	for _, f := range Features() {
		want, out := compileWithFile(t, f.Rules)
		if want == nil {
			t.Errorf("%s: expected rules that file accepts, got: %s", f.Name, out)
			continue
		}
		db, err := rules.Compile([]rules.File{{Name: "feature", Data: []byte(f.Rules)}})
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", f.Name, err)
			continue
		}
		got := db.Encode()
		entries += len(want)/rules.EntrySize - 1
		if d := diffEntries(want, got); len(d) > 0 {
			t.Errorf("%s: %d entries differ: %s", f.Name, len(d), strings.Join(d[:min(len(d), 5)], "\n"))
		}
		// The table must keep what the engine reads of each entry.
		back, err := rules.UnmarshalTable(db.MarshalTable())
		if err != nil {
			t.Errorf("%s: expected no error, got: %v", f.Name, err)
			continue
		}
		if err := sameTable(db, back); err != nil {
			t.Errorf("%s: %v", f.Name, err)
		}
	}
	t.Logf("%d entries", entries)
}

// diffEntries describes each entry of got that differs from want.
func diffEntries(want, got []byte) []string {
	var out []string
	if len(want) != len(got) {
		out = append(out, fmt.Sprintf("expected %d bytes, got: %d", len(want), len(got)))
	}
	for i := 0; i+rules.EntrySize <= min(len(want), len(got)); i += rules.EntrySize {
		w, g := want[i:i+rules.EntrySize], got[i:i+rules.EntrySize]
		if bytes.Equal(w, g) {
			continue
		}
		var which []string
		for _, f := range fields {
			if !bytes.Equal(w[f.from:f.to], g[f.from:f.to]) {
				which = append(which, fmt.Sprintf("%s: expected % x, got % x", f.name, trim(w[f.from:f.to]), trim(g[f.from:f.to])))
			}
		}
		out = append(out, fmt.Sprintf("line %d: %v", binary.LittleEndian.Uint32(w[20:]), which))
	}
	return out
}

// TestRefusedRulesMatchFile checks that the port refuses the rules that file
// refuses.
func TestRefusedRulesMatchFile(t *testing.T) {
	t.Parallel()
	const first = "0 string FEAT first\n"
	refused, alone := Refused(), RefusedAlone()
	all := make([]string, 0, len(refused)+len(alone))
	for _, r := range refused {
		all = append(all, first+r+"\n")
	}
	for _, r := range alone {
		all = append(all, r+"\n")
	}
	for _, text := range all {
		if mgc, _ := compileWithFile(t, text); mgc != nil {
			t.Errorf("%q: expected rules that file refuses, got rules that it accepts", text)
		}
		if _, err := rules.Compile([]rules.File{{Name: "feature", Data: []byte(text)}}); err == nil {
			t.Errorf("%q: expected an error, got none", text)
		}
	}
}
