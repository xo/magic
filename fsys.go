package magic

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/xo/magic/internal/engine"
)

// FileInfo is what DetectFS reads of the stat of a file.
type FileInfo struct {
	// Mode holds the type and the permissions of the file.
	Mode fs.FileMode
	// Size is the size of a regular file in bytes.
	Size int64
	// Rdev is st_rdev of stat(2): the number of a device, which is printed
	// as its major and minor numbers, as in "character special (1/3)". It
	// is split as the C library of the system splits it. On a system where
	// libmagic prints no numbers, such as Windows, it is not read.
	Rdev uint64
}

// FS is the file system that DetectFS reads. It takes each name as the
// caller gives it, and DetectFS prints the name in some descriptions, such
// as "symbolic link to x" and "cannot open `x' (No such file or
// directory)".
//
// An error that wraps a syscall.Errno is printed with the text of the C
// library, as file prints it. An error that wraps fs.ErrNotExist or
// fs.ErrPermission without an errno is printed as ENOENT or EACCES.
type FS interface {
	// Open opens a file to read. A file that is also an io.ReaderAt, as an
	// *os.File is, gives the same result as DetectFile. For a file that is
	// not, the rules that read from the end of a large file or past the
	// limit see no data there. Open must not block on a FIFO that has no
	// writer, because libmagic opens each file with O_NONBLOCK.
	Open(name string) (fs.File, error)
	// Stat follows a symbolic link, and Lstat does not.
	Stat(name string) (FileInfo, error)
	Lstat(name string) (FileInfo, error)
	// ReadLink returns the target of a symbolic link.
	ReadLink(name string) (string, error)
	// Access is access(2). It returns nil when the caller may use the file
	// with mode, which is AccessWrite or AccessExecute. libmagic asks it
	// for a file that it cannot open, to print "writable, executable,
	// regular file, no read permission".
	Access(name string, mode uint32) error
}

// The modes of FS.Access, W_OK and X_OK of access(2).
const (
	AccessExecute = engine.AccessExecute
	AccessWrite   = engine.AccessWrite
)

// errNoFS is the error of DetectFS without a file system.
var errNoFS = errors.New("magic: the file system is nil")

// DetectFS identifies the file at name in fsys, as file does. It never calls
// the os package for the file, so a program can give a file system of its
// own. Its Result has the same forms as the Result of DetectFile.
//
// DetectFS differs from DetectFile for a file that cannot be found or opened.
// It returns no error, and its Result holds the text that file prints, such
// as "cannot open `x' (No such file or directory)", in Description, MIME and
// Charset, as libmagic gives it for each. With WithErrors, it returns the
// error of libmagic instead, such as "cannot stat `x' (No such file or
// directory)", after the prefix "magic: ", as a *DetectError with a Result
// that keeps the forms that did not fail (D71, D72).
func DetectFS(ctx context.Context, fsys FS, name string, opts ...Option) (Result, error) {
	if fsys == nil {
		return Result{}, errNoFS
	}
	o, err := apply(opts)
	if err != nil {
		return Result{}, err
	}
	e, err := load()
	if err != nil {
		return Result{}, err
	}
	stat := fsys.Lstat
	if o.flags&engine.Symlink != 0 {
		stat = fsys.Stat
	}
	// libmagic names a file that is not regular by its kind. For a file that
	// it cannot stat or open, it prints the same text for each form, and
	// gives no extension or Apple code.
	fi, err := stat(name)
	failed := err != nil
	if !failed && fi.Mode.IsRegular() {
		f, err := fsys.Open(name)
		if err != nil {
			failed = true
		} else {
			// The file is only opened, so an error of Close changes
			// nothing.
			_ = f.Close()
		}
	}
	o.kindOnly = failed || !fi.Mode.IsRegular()
	efs := engineFS{fsys}
	return o.detect(func(c engine.Call) (string, error) {
		c.FS = efs
		return e.FileContext(ctx, name, c)
	}, func() ([]byte, error) {
		f, err := fsys.Open(name)
		if err != nil {
			return nil, fmt.Errorf("magic: %w", err)
		}
		// The file is only read, so an error of Close changes nothing.
		defer func() { _ = f.Close() }()
		return readHead(f, o.headSize())
	})
}

// engineFS gives an FS to the engine.
type engineFS struct{ fsys FS }

// Open implements engine.FS.
func (f engineFS) Open(name string) (fs.File, error) {
	return f.fsys.Open(name) //nolint:wrapcheck // strerror reads the error as the file system gives it
}

// Stat implements engine.FS.
func (f engineFS) Stat(name string) (engine.FileInfo, error) {
	fi, err := f.fsys.Stat(name)
	return engine.FileInfo(fi), err
}

// Lstat implements engine.FS.
func (f engineFS) Lstat(name string) (engine.FileInfo, error) {
	fi, err := f.fsys.Lstat(name)
	return engine.FileInfo(fi), err
}

// ReadLink implements engine.FS.
func (f engineFS) ReadLink(name string) (string, error) {
	return f.fsys.ReadLink(name) //nolint:wrapcheck // strerror reads the error as the file system gives it
}

// Access implements engine.FS.
func (f engineFS) Access(name string, mode uint32) error {
	return f.fsys.Access(name, mode) //nolint:wrapcheck // strerror reads the error as the file system gives it
}
