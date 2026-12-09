package magic

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// memFS is a file system in memory, as a program gives one to DetectFS. Its
// errors wrap fs.ErrNotExist and fs.ErrPermission, with no errno.
type memFS map[string]memEntry

type memEntry struct {
	mode   fs.FileMode
	data   []byte
	target string
	rdev   uint64
	denied bool
}

func (m memFS) Open(name string) (fs.File, error) {
	e, err := m.follow(name)
	if err != nil {
		return nil, err
	}
	if e.denied {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return &memFile{Reader: bytes.NewReader(e.data), e: e, name: name}, nil
}

func (m memFS) Stat(name string) (FileInfo, error) {
	e, err := m.follow(name)
	if err != nil {
		return FileInfo{}, err
	}
	return e.info(), nil
}

func (m memFS) Lstat(name string) (FileInfo, error) {
	e, ok := m[name]
	if !ok {
		return FileInfo{}, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return e.info(), nil
}

func (m memFS) ReadLink(name string) (string, error) {
	e, ok := m[name]
	if !ok || e.mode&fs.ModeSymlink == 0 {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return e.target, nil
}

func (m memFS) Access(name string, _ uint32) error {
	if _, err := m.follow(name); err != nil {
		return err
	}
	return &fs.PathError{Op: "access", Path: name, Err: fs.ErrPermission}
}

// follow returns the entry of name, after one link.
func (m memFS) follow(name string) (memEntry, error) {
	e, ok := m[name]
	if ok && e.mode&fs.ModeSymlink != 0 {
		e, ok = m[e.target]
	}
	if !ok {
		return memEntry{}, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return e, nil
}

func (e memEntry) info() FileInfo {
	return FileInfo{Mode: e.mode, Size: int64(len(e.data)), Rdev: e.rdev}
}

type memFile struct {
	*bytes.Reader
	e    memEntry
	name string
}

func (f *memFile) Stat() (fs.FileInfo, error) { return memInfo{f}, nil }
func (f *memFile) Close() error               { return nil }

type memInfo struct{ f *memFile }

func (i memInfo) Name() string       { return i.f.name }
func (i memInfo) Size() int64        { return int64(len(i.f.e.data)) }
func (i memInfo) Mode() fs.FileMode  { return i.f.e.mode }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return i.f.e.mode.IsDir() }
func (i memInfo) Sys() any           { return nil }

func testFS(t *testing.T) memFS {
	t.Helper()
	gif, err := os.ReadFile(filepath.Join("testdata", "gif.gif"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return memFS{
		"a.gif":    {mode: 0o644, data: gif},
		"empty":    {mode: 0o644},
		"secret":   {mode: 0, data: []byte("secret\n"), denied: true},
		"dir":      {mode: fs.ModeDir | 0o755},
		"link":     {mode: fs.ModeSymlink | 0o777, target: "a.gif"},
		"broken":   {mode: fs.ModeSymlink | 0o777, target: "nowhere"},
		"fifo":     {mode: fs.ModeNamedPipe | 0o644},
		"/dev/zz":  {mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, rdev: 0x103},
		"setuid":   {mode: fs.ModeSetuid | 0o755, data: []byte("hello\n")},
		"sticky":   {mode: fs.ModeDir | fs.ModeSticky | 0o777},
		"no-write": {mode: 0o444, data: []byte("hello\n")},
	}
}

// TestDetectFS holds DetectFS to what file prints for each kind of file.
// TestFSMatchesTheOracle in the test module holds the same kinds to
// libmagic.
func TestDetectFS(t *testing.T) {
	t.Parallel()
	fsys := testFS(t)
	tests := []struct {
		name, desc, mime, charset string
		opts                      []Option
	}{
		{"a.gif", "GIF image data, version 89a, 1375 x 825", "image/gif", "binary", nil},
		{"empty", "empty", "inode/x-empty", "binary", nil},
		{"secret", "regular file, no read permission", "regular file, no read permission", "regular file, no read permission", nil},
		{"dir", "directory", "inode/directory", "binary", nil},
		{"link", "symbolic link to a.gif", "inode/symlink", "binary", nil},
		{"link", "GIF image data, version 89a, 1375 x 825", "image/gif", "binary", []Option{WithFollowSymlinks()}},
		{"broken", "broken symbolic link to nowhere", "inode/symlink", "", nil},
		{"fifo", "fifo (named pipe)", "inode/fifo", "binary", nil},
		{"setuid", "setuid , ASCII text", "text/plain", "us-ascii", nil},
		{"sticky", "sticky, directory", "inode/directory", "binary", nil},
		{"missing", "cannot open `missing' (No such file or directory)", "cannot open `missing' (No such file or directory)", "cannot open `missing' (No such file or directory)", nil},
	}
	for _, test := range tests {
		r, err := DetectFS(context.Background(), fsys, test.name, test.opts...)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if r.Description != test.desc {
			t.Errorf("expected %q, got: %q", test.desc, r.Description)
		}
		if r.MIME != test.mime {
			t.Errorf("expected %q, got: %q", test.mime, r.MIME)
		}
		if r.Charset != test.charset {
			t.Errorf("expected %q, got: %q", test.charset, r.Charset)
		}
	}
	r, err := DetectFS(context.Background(), fsys, "a.gif")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if len(r.Extensions) != 1 || r.Extensions[0] != "gif" || r.Apple != "8BIMGIFf" {
		t.Errorf("expected %q and %q, got: %q and %q", []string{"gif"}, "8BIMGIFf", r.Extensions, r.Apple)
	}
	r, err = DetectFS(context.Background(), fsys, "missing")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if exp := "cannot open `missing' (No such file or directory)"; r.ContentType() != exp {
		t.Errorf("expected %q, got: %q", exp, r.ContentType())
	}
	if r.Extensions != nil || r.Apple != "" {
		t.Errorf("expected no extension and no Apple code, got: %q and %q", r.Extensions, r.Apple)
	}
}

// TestDetectFSDevice holds the device numbers, which libmagic splits as the
// C library of Linux does.
func TestDetectFSDevice(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("the device numbers are split as on Linux")
	}
	r, err := DetectFS(context.Background(), testFS(t), "/dev/zz")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if exp := "character special (1/3)"; r.Description != exp {
		t.Errorf("expected %q, got: %q", exp, r.Description)
	}
}

func TestDetectFSErrors(t *testing.T) {
	t.Parallel()
	fsys := testFS(t)
	// A form that libmagic finds is kept: with -E, file prints the MIME
	// type of a broken link.
	for _, test := range []struct{ name, exp, mime string }{
		{"missing", "magic: cannot stat `missing' (No such file or directory)", ""},
		{"broken", "magic: broken symbolic link to nowhere (No such file or directory)", "inode/symlink"},
		{"secret", "magic: Unreadable file", ""},
	} {
		r, err := DetectFS(context.Background(), fsys, test.name, WithErrors())
		if err == nil || err.Error() != test.exp {
			t.Errorf("expected %q, got: %v", test.exp, err)
		}
		if r.MIME != test.mime {
			t.Errorf("%s: expected %q, got: %q", test.name, test.mime, r.MIME)
		}
	}
	// The Charset of a broken link is "" with no error, which is the NULL of
	// libmagic, and only its description failed (D72).
	r, err := DetectFS(context.Background(), fsys, "broken", WithErrors())
	var de *DetectError
	if !errors.As(err, &de) {
		t.Fatalf("expected a *DetectError, got: %v", err)
	}
	for _, test := range []struct {
		form Form
		exp  bool
	}{
		{FormDescription, true},
		{FormMIME, false},
		{FormCharset, false},
		{FormContentType, false},
	} {
		if got := de.Failed(test.form); got != test.exp {
			t.Errorf("%d: expected %t, got: %t", test.form, test.exp, got)
		}
	}
	if r.Charset != "" {
		t.Errorf("expected %q, got: %q", "", r.Charset)
	}
	if _, err := DetectFS(context.Background(), nil, "a.gif"); !errors.Is(err, errNoFS) {
		t.Errorf("expected %v, got: %v", errNoFS, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DetectFS(ctx, fsys, "a.gif"); !errors.Is(err, ErrStopped) {
		t.Errorf("expected %v, got: %v", ErrStopped, err)
	}
}

// TestDetectFSMatchesDetectFile holds DetectFS with a file system of the os
// package to DetectFile, on the samples.
func TestDetectFSMatchesDetectFile(t *testing.T) {
	t.Parallel()
	names, err := filepath.Glob(filepath.Join("testdata", "*"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	for _, name := range names {
		want, err := DetectFile(context.Background(), name)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		got, err := DetectFS(context.Background(), osTestFS{}, name)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got.String() != want.String() || got.ContentType() != want.ContentType() || got.Apple != want.Apple {
			t.Errorf("%s: expected %q, got: %q", name, want, got)
		}
	}
}

// osTestFS is a file system of the os package that is not the one of the
// engine.
type osTestFS struct{}

func (osTestFS) Open(name string) (fs.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err //nolint:wrapcheck // the test gives the error of the os package, as a program does
	}
	return f, nil
}

func (osTestFS) Stat(name string) (FileInfo, error)  { return osInfo(os.Stat(name)) }
func (osTestFS) Lstat(name string) (FileInfo, error) { return osInfo(os.Lstat(name)) }
func (osTestFS) ReadLink(name string) (string, error) {
	return os.Readlink(name) //nolint:wrapcheck // the test gives the error of the os package, as a program does
}
func (osTestFS) Access(string, uint32) error { return nil }

func osInfo(fi fs.FileInfo, err error) (FileInfo, error) {
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Mode: fi.Mode(), Size: fi.Size()}, nil
}

func TestUncompressNoReport(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte("hello world\n")); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	r, err := Detect(context.Background(), buf.Bytes(), WithUncompressNoReport())
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if exp := "ASCII text"; r.Description != exp {
		t.Errorf("expected %q, got: %q", exp, r.Description)
	}
	if exp := "text/plain; charset=us-ascii"; r.ContentType() != exp {
		t.Errorf("expected %q, got: %q", exp, r.ContentType())
	}
	r, err = Detect(context.Background(), buf.Bytes(), WithDecompress())
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if exp := "text/plain; charset=us-ascii compressed-encoding=application/gzip; charset=binary"; r.ContentType() != exp {
		t.Errorf("expected %q, got: %q", exp, r.ContentType())
	}
}
