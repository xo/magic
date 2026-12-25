package rar

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// TestRARLABLock holds that rar refuses to change a locked archive of RAR 1.5 to
// 4.x, and each locked volume, and that the lock of rar is the one of the Writer
// (D75). It skips without rar.
func TestRARLABLock(t *testing.T) {
	t.Parallel()
	needRAR(t)
	files := repairSamples()
	for _, o := range []WriterOptions{
		{Format: RAR15, Level: 1},
		{Format: RAR20, Level: 1, Recovery: 5},
		{Format: RAR29, Level: 1},
		{Format: RAR29, Level: 1, Password: "x", EncryptHeaders: true},
		{Format: RAR15, Level: 1, VolumeSize: 12000},
		{Format: RAR20, Level: 1, VolumeSize: 12000},
		{Format: RAR29, Level: 1, VolumeSize: 12000, PartNames: true},
	} {
		t.Run(fmt.Sprintf("%s %q %d", formatName(o.Format), o.Password, o.VolumeSize), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "note", []byte("a comment"))
			run := func(command, name string, more ...string) (string, error) {
				cmd := exec.Command("rar", append(append(strings.Fields(command), "-y", "-px", name), more...)...) //nolint:gosec // the test gives the arguments
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				return string(out), err //nolint:wrapcheck // the test looks at the exit code
			}
			open := archive(t, &o, files)
			o.Lock = true
			for i, b := range archive(t, &o, files) {
				name := fmt.Sprintf("a.part%d.rar", i+1)
				for _, command := range []string{"k", "c -znote", "d", "rn"} {
					writeFile(t, dir, name, b)
					var more []string
					switch command {
					case "d":
						more = []string{"first"}
					case "rn":
						more = []string{"first", "other"}
					}
					out, err := run(command, name, more...)
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != 4 || !strings.Contains(out, "Locked archive") {
						t.Errorf("volume %d: %s: expected that rar refuses, got: %v\n%s", i, command, err, out)
					}
					if !bytes.Equal(loadFile(t, dir, name), b) {
						t.Errorf("volume %d: %s: expected the same archive, got: another one", i, command)
					}
				}
			}
			for i, b := range open {
				name := fmt.Sprintf("b.part%d.rar", i+1)
				writeFile(t, dir, name, b)
				if out, err := run("k", name); err != nil {
					t.Fatalf("volume %d: expected no error, got: %v\n%s", i, err, out)
				}
				b := loadFile(t, dir, name)
				if main, err := parseHead(b[len(sig15):]); err != nil || main.kind != head15Main || main.flags&main15Lock == 0 {
					t.Errorf("volume %d: expected a lock from rar, got: %+v, %v", i, main, err)
				}
			}
		})
	}
}
