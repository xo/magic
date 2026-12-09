package diff

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/xo/magic"
	"github.com/xo/magic/internal/engine"
	"github.com/xo/magic/internal/table"
	"github.com/xo/magic/test/oracle"
)

// TestFSMatchesTheOracle holds DetectFS and the FS of the engine to libmagic
// for each kind of file that fsmagic names, and for files that cannot be
// stat'd or opened. The FS of the test reads the os package, as a program
// that gives its own file system does, and is not the FS of the engine.
func TestFSMatchesTheOracle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the kinds of files are made for Linux")
	}
	o := oracle.Open(t)
	db, err := table.Load()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	e := engine.New(db)
	paths := kindsOfFiles(t)
	var diffs []string
	asked := 0
	flags := []engine.Flags{
		engine.None, engine.MimeType, engine.MimeEncoding, engine.Mime,
		engine.Extension, engine.Apple, engine.Symlink, engine.Devices,
		engine.Error, engine.Error | engine.Mime, engine.Symlink | engine.Error,
	}
	for _, p := range paths {
		for _, f := range flags {
			want, err := askFile(o, p, int(f))
			if err != nil {
				t.Fatal(err)
			}
			got, gerr := e.FileContext(context.Background(), p, engine.Call{Flags: f, FS: engineOS{}})
			asked++
			if d := compare(want, got, gerr); d != "" {
				diffs = append(diffs, fmt.Sprintf("%s, flags 0x%x: %s", p, int(f), d))
			}
		}
		r, err := magic.DetectFS(context.Background(), osFS{}, p)
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", p, err)
		}
		for _, form := range []struct {
			name  string
			flags int
			got   string
		}{
			{"description", oracle.None, r.Description},
			{"mime-type", oracle.MimeType, r.MIME},
			{"mime-encoding", oracle.MimeEncoding, r.Charset},
			{"mime", oracle.Mime, r.ContentType()},
		} {
			want, err := askFile(o, p, form.flags)
			if err != nil {
				t.Fatal(err)
			}
			asked++
			if want.Err == "" && want.Text != form.got {
				diffs = append(diffs, fmt.Sprintf("%s, DetectFS %s: expected %q, got: %q", p, form.name, want.Text, form.got))
			}
		}
		// With WithErrors, a form that libmagic fails is "", the other forms
		// are kept, and the DetectError names each form that failed (D71,
		// D72).
		r, rerr := magic.DetectFS(context.Background(), osFS{}, p, magic.WithErrors())
		var de *magic.DetectError
		if rerr != nil && !errors.As(rerr, &de) {
			t.Fatalf("%s: expected a *magic.DetectError, got: %v", p, rerr)
		}
		for _, form := range []struct {
			form  magic.Form
			flags int
			got   string
		}{
			{magic.FormDescription, oracle.None, r.Description},
			{magic.FormMIME, oracle.MimeType, r.MIME},
			{magic.FormCharset, oracle.MimeEncoding, r.Charset},
		} {
			want, err := askFile(o, p, form.flags|oracle.Error)
			if err != nil {
				t.Fatal(err)
			}
			asked++
			exp, fails := want.Text, want.Err != ""
			if fails {
				exp = ""
			}
			if exp != form.got {
				diffs = append(diffs, fmt.Sprintf("%s, DetectFS with WithErrors form %d: expected %q, got: %q", p, form.form, exp, form.got))
			}
			if got := de != nil && de.Failed(form.form); got != fails {
				diffs = append(diffs, fmt.Sprintf("%s, DetectFS with WithErrors form %d: expected a failure %t, got: %t", p, form.form, fails, got))
			}
		}
	}
	t.Logf("%d files, %d questions", len(paths), asked)
	for _, d := range diffs {
		t.Error(d)
	}
}

// noText is the answer of the oracle when libmagic returns NULL with no
// error, as it does when it prints nothing. The engine then returns "", and
// so does each form of a Result.
const noText = "libmagic returned no text and no error"

// askFile asks the oracle about the file at path, and gives the answer
// noText as "".
func askFile(o *oracle.Oracle, path string, flags int) (oracle.Answer, error) {
	a, err := o.File(path, flags)
	if a.Err == noText {
		a.Err = ""
	}
	return a, err
}

// kindsOfFiles makes one file of each kind in a temporary folder, and
// returns their paths with /dev/null and a path that does not exist.
func kindsOfFiles(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, data string, mode fs.FileMode) {
		if err := os.WriteFile(path(name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("text", "hello, world\n", 0o644)
	write("empty", "", 0o644)
	write("script", "#!/bin/sh\necho hi\n", 0o755)
	write("setuid", "hello\n", 0o4755|fs.ModeSetuid)
	write("sticky", "", 0o644|fs.ModeSticky)
	paths := []string{path("text"), path("empty"), path("script"), path("setuid"), path("sticky")}
	if os.Geteuid() != 0 {
		// root opens a file that has no permission, so the test has no
		// such file as root.
		write("unreadable", "secret\n", 0)
		write("unreadable-x", "secret\n", 0o300)
		paths = append(paths, path("unreadable"), path("unreadable-x"))
	}
	if err := os.Mkdir(path("dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path("fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, l := range [][2]string{{"text", "link"}, {"nowhere", "broken"}, {"dir", "link-dir"}} {
		if err := os.Symlink(l[0], path(l[1])); err != nil {
			t.Fatal(err)
		}
	}
	return append(paths, path("dir"), path("fifo"), path("link"), path("broken"), path("link-dir"),
		path("missing"), path("text")+"/below", "/dev/null")
}

// osFS is the file system of the os package, as a program gives it to
// DetectFS.
type osFS struct{}

func (osFS) Open(name string) (fs.File, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (osFS) Stat(name string) (magic.FileInfo, error)  { return statOf(os.Stat(name)) }
func (osFS) Lstat(name string) (magic.FileInfo, error) { return statOf(os.Lstat(name)) }
func (osFS) ReadLink(name string) (string, error)      { return os.Readlink(name) }
func (osFS) Access(name string, mode uint32) error     { return syscall.Access(name, mode) }

func statOf(fi fs.FileInfo, err error) (magic.FileInfo, error) {
	if err != nil {
		return magic.FileInfo{}, err
	}
	var rdev uint64
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		rdev = s.Rdev
	}
	return magic.FileInfo{Mode: fi.Mode(), Size: fi.Size(), Rdev: rdev}, nil
}

// engineOS is osFS for the engine.
type engineOS struct{ osFS }

func (f engineOS) Stat(name string) (engine.FileInfo, error) {
	fi, err := f.osFS.Stat(name)
	return engine.FileInfo(fi), err
}

func (f engineOS) Lstat(name string) (engine.FileInfo, error) {
	fi, err := f.osFS.Lstat(name)
	return engine.FileInfo(fi), err
}
