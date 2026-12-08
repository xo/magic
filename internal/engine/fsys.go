package engine

import (
	"io/fs"
	"os"
)

// FileInfo is what the engine reads of the stat of a file.
type FileInfo struct {
	Mode fs.FileMode
	Size int64
	// Rdev is st_rdev, the number of a device, which fsmagic prints as its
	// major and minor numbers.
	Rdev uint64
}

// FS is the file system that FileContext reads. A Call with no FS reads the
// file system of the os package.
type FS interface {
	// Open opens a file to read. When the file is an io.ReaderAt, the
	// engine reads the end of it and the parts that a detector asks for.
	// It must not block on a FIFO, as libmagic opens with O_NONBLOCK.
	Open(name string) (fs.File, error)
	// Stat follows a link, and Lstat does not.
	Stat(name string) (FileInfo, error)
	Lstat(name string) (FileInfo, error)
	// ReadLink returns the target of a link.
	ReadLink(name string) (string, error)
	// Access is access(2): it returns nil when the caller may use the file
	// with mode, which is AccessWrite or AccessExecute.
	Access(name string, mode uint32) error
}

// The modes of Access, W_OK and X_OK of access(2).
const (
	AccessExecute uint32 = 0x1
	AccessWrite   uint32 = 0x2
)

// osFS is the file system of the os package.
type osFS struct{}

// Open implements FS. It opens as file_or_fd does, so that a FIFO with no
// writer does not block.
func (osFS) Open(name string) (fs.File, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, err //nolint:wrapcheck // strerror reads the error as the file system gives it
	}
	return f, nil
}

// Stat implements FS.
func (osFS) Stat(name string) (FileInfo, error) { return statInfo(os.Stat(name)) }

// Lstat implements FS.
func (osFS) Lstat(name string) (FileInfo, error) { return statInfo(os.Lstat(name)) }

// ReadLink implements FS.
func (osFS) ReadLink(name string) (string, error) {
	return os.Readlink(name) //nolint:wrapcheck // strerror reads the error as the file system gives it
}

// Access implements FS.
func (osFS) Access(name string, mode uint32) error { return access(name, mode) }

// statInfo returns the FileInfo of a stat of the os package.
func statInfo(fi fs.FileInfo, err error) (FileInfo, error) {
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Mode: fi.Mode(), Size: fi.Size(), Rdev: rdevOf(fi)}, nil
}
