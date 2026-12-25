// Copyright (c) Ian F. Darwin 1986-1995.
// Software written by Ian F. Darwin and others;
// maintained 1995-present by Christos Zoulas and others.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice immediately at the beginning of the file, without modification,
//    this list of conditions, and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR
// ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
// Copyright (c) Christos Zoulas 2003.
// All Rights Reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice immediately at the beginning of the file, without modification,
//    this list of conditions, and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR
// ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
// This file translates src/fsmagic.c, src/magic.c of file to Go, at the commit
// that docs/upstream/upstreams.tsv names (D29, D48).

package engine

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"syscall"
)

// This file is file_or_fd of magic.c with file_fsmagic of fsmagic.c: what
// libmagic says of a path before it reads the file, and how it reads it.

// File returns what libmagic says of the file at path with flags, as
// magic_file.
func (e *Engine) File(path string, flags Flags) (string, error) {
	return e.FileContext(context.Background(), path, Call{Flags: flags})
}

// FileContext is File with a context and a limit.
func (e *Engine) FileContext(ctx context.Context, path string, c Call) (string, error) {
	st := e.newState(ctx, c)
	switch st.fsmagic(path) {
	case -1:
		return st.result(-1)
	case 1:
		return st.result(1)
	}
	if b := st.shared.buf; b != nil {
		return st.whole(b)
	}
	f, err := st.fsys.Open(path)
	if err != nil {
		if fi, serr := st.fsys.Stat(path); serr == nil && !st.unreadable(path, fi) {
			return st.result(-1)
		}
		return st.result(1)
	}
	defer func() {
		if f != nil {
			// The file is only read, so an error of Close changes nothing.
			_ = f.Close()
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return st.result(1)
	}
	if fi.Mode()&fs.ModeNamedPipe != 0 {
		return st.pipe(f, path, fi)
	}
	size := int64(st.bytesMax)
	if fi.Mode().IsRegular() {
		size = min(fi.Size(), size)
	}
	data := st.newBuffer(int(size))
	n, err := io.ReadFull(f, data)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		st.errorf("cannot read `%s' (%s)", path, strerror(err))
		return st.result(-1)
	}
	data = data[:n]
	info := &fileInfo{regular: fi.Mode().IsRegular(), size: fi.Size()}
	// A file of the os package is an io.ReaderAt. A file of another FS
	// that is not has no tail, as a file whose end cannot be read.
	if ra, ok := f.(io.ReaderAt); ok {
		info.r = ra
	}
	switch {
	case fi.Size() <= int64(n):
		info.tail = data
	case info.r != nil:
		tl := min(fi.Size(), int64(st.bytesMax))
		info.tail = st.newBuffer(int(tl))
		if _, err := info.r.ReadAt(info.tail, fi.Size()-tl); err != nil {
			info.tail = nil
		}
	}
	b := &buffer{data: data, file: info, mode: statMode(fi.Mode())}
	if c.Shared == nil || !info.regular {
		return st.result(st.buffer(b, n))
	}
	// The other calls read the same file, and not a file that changed.
	st.shared.f, f = f, nil
	return st.whole(b)
}

// pipeBuf is PIPE_BUF of Linux: file_or_fd stops reading a pipe after a
// read that gives less.
const pipeBuf = 4096

// pipe is the part of file_or_fd that reads a FIFO. It reads until a read
// gives less than PIPE_BUF. sread waits up to half a second for a pipe that
// has no data, and a FIFO that has no writer reads as empty at once.
func (st *state) pipe(f io.Reader, path string, fi fs.FileInfo) (string, error) {
	data := make([]byte, st.bytesMax)
	n := 0
	for n < len(data) {
		r, err := f.Read(data[n:])
		n += r
		if err != nil || r < pipeBuf {
			break
		}
	}
	if n == 0 {
		// libmagic cannot read it, but it could stat it.
		if !st.unreadable(path, FileInfo{Mode: fi.Mode(), Size: fi.Size()}) {
			return st.result(-1)
		}
		return st.result(1)
	}
	data = data[:n]
	info := &fileInfo{size: fi.Size()}
	return st.result(st.buffer(&buffer{data: data, file: info, mode: statMode(fi.Mode())}, n))
}

// unreadable is unreadable_info: a file that libmagic can stat and not
// open. With the flag Error, it is an error, and it returns false.
func (st *state) unreadable(path string, fi FileInfo) bool {
	if st.flags&Error != 0 {
		st.errorf("Unreadable file")
		return false
	}
	if st.fsys.Access(path, AccessWrite) == nil {
		st.printf("writable, ")
	}
	if st.fsys.Access(path, AccessExecute) == nil {
		st.printf("executable, ")
	}
	if fi.Mode.IsRegular() {
		st.printf("regular file, ")
	}
	st.printf("no read permission")
	return true
}

// statMode returns st_mode for m.
func statMode(m fs.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	switch {
	case m.IsRegular():
		v |= 0o100000
	case m.IsDir():
		v |= 0o040000
	case m&fs.ModeSymlink != 0:
		v |= 0o120000
	case m&fs.ModeNamedPipe != 0:
		v |= 0o010000
	case m&fs.ModeSocket != 0:
		v |= 0o140000
	case m&fs.ModeCharDevice != 0:
		v |= 0o020000
	case m&fs.ModeDevice != 0:
		v |= 0o060000
	}
	return v
}

// fsmagic is file_fsmagic. It returns 1 when the kind of the file is the
// answer, 0 when the file must be read, and -1 on an error.
func (st *state) fsmagic(fn string) int {
	mime := st.flags & Mime
	silent := st.flags&(Apple|Extension) != 0
	did := 0
	comma := func() string {
		did++
		if did > 1 {
			return ", "
		}
		return ""
	}
	var fi FileInfo
	var err error
	if st.flags&Symlink == 0 {
		fi, err = st.fsys.Lstat(fn)
	} else {
		fi, err = st.fsys.Stat(fn)
	}
	if err != nil {
		if st.flags&Error != 0 {
			st.errorf("cannot stat `%s' (%s)", fn, strerror(err))
			return -1
		}
		st.printf("cannot open `%s' (%s)", fn, strerror(err))
		return 0
	}
	m := fi.Mode
	ret := 1
	if mime == 0 && !silent {
		// pr_flags of fsmagic.c prints the comma before each name.
		for _, f := range []struct {
			mode fs.FileMode
			name string
		}{{fs.ModeSetuid, "setuid"}, {fs.ModeSetgid, "setgid"}, {fs.ModeSticky, "sticky"}} {
			if m&f.mode != 0 {
				st.printf("%s%s", comma(), f.name)
			}
		}
	}
	say := func(sub, desc string) {
		switch {
		case mime != 0:
			st.mime(sub)
		case silent:
		default:
			st.printf("%s%s", comma(), desc)
		}
	}
	switch {
	case m.IsDir():
		say("directory", "directory")
	case m&fs.ModeCharDevice != 0:
		if st.flags&Devices != 0 {
			ret = 0
			break
		}
		say("chardevice", "character special"+rdev(fi))
	case m&fs.ModeDevice != 0:
		if st.flags&Devices != 0 {
			ret = 0
			break
		}
		say("blockdevice", "block special"+rdev(fi))
	case m&fs.ModeNamedPipe != 0:
		if st.flags&Devices != 0 {
			break
		}
		say("fifo", "fifo (named pipe)")
	case m&fs.ModeSymlink != 0:
		target, err := st.fsys.ReadLink(fn)
		if err != nil || target == "" {
			if st.flags&Error != 0 {
				st.errorf("unreadable symlink `%s' (%s)", fn, strerror(err))
				return -1
			}
			say("symlink", "unreadable symlink `"+fn+"' ("+strerror(err)+")")
			break
		}
		if err := st.linkTarget(fn, target); err != nil {
			return st.badLink(target, err)
		}
		if st.flags&Symlink != 0 {
			// libmagic follows the link with magic_file here, but it
			// never gets here, because it stats with stat for this flag.
			break
		}
		say("symlink", "symbolic link to "+target)
	case m&fs.ModeSocket != 0:
		say("socket", "socket")
	case m.IsRegular():
		if st.flags&Devices == 0 && fi.Size == 0 {
			say("x-empty", "empty")
			break
		}
		ret = 0
	default:
		st.errorf("invalid mode 0%o", statMode(m))
		return -1
	}
	if !silent && mime == 0 && did > 0 && ret == 0 {
		st.printf(" ")
	}
	if ret == 1 && silent {
		return 0
	}
	return ret
}

// linkTarget is the check of fsmagic for a broken link: on Linux libmagic
// stats the link itself, and elsewhere its target. It returns the error of
// the stat, or nil when the target exists.
func (st *state) linkTarget(fn, target string) error {
	_, err := st.fsys.Stat(fn)
	if err == nil || pathIsLinux {
		return err
	}
	// libmagic puts a relative target after the folder of the link, up to
	// its last '/'.
	if !strings.HasPrefix(target, "/") {
		if i := strings.LastIndexByte(fn, '/'); i >= 0 {
			target = fn[:i+1] + target
		}
	}
	_, err = st.fsys.Stat(target)
	return err
}

// badLink is bad_link of fsmagic.c. err is the error of the stat, which
// file_error prints after the text.
func (st *state) badLink(target string, err error) int {
	mime := st.flags & Mime
	switch {
	case mime&MimeType != 0:
		st.printf("inode/symlink")
	case mime == 0:
		if st.flags&Error != 0 {
			st.errorf("broken symbolic link to %s (%s)", target, strerror(err))
			return -1
		}
		st.printf("broken symbolic link to %s", target)
	}
	return 1
}

// strerror is the text of strerror of glibc for the error of a system call.
func strerror(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if s, ok := errnoText[errno]; ok {
			return s
		}
	}
	switch {
	case err == nil:
		return "Success"
	case errors.Is(err, fs.ErrNotExist):
		// The error of an FS that is not of the os package has no errno,
		// and the errno of Windows has a text of its own. file prints the
		// text of the C library.
		return "No such file or directory"
	case errors.Is(err, fs.ErrPermission):
		return "Permission denied"
	case errors.As(err, &errno):
		s := errno.Error()
		return strings.ToUpper(s[:1]) + s[1:]
	}
	return err.Error()
}

// mime prints the MIME type of a kind of file, as handle_mime.
func (st *state) mime(sub string) {
	if st.flags&MimeType != 0 {
		st.printf("inode/%s", sub)
		if st.flags&MimeEncoding != 0 {
			st.printf("; charset=")
		}
	}
	if st.flags&MimeEncoding != 0 {
		st.printf("binary")
	}
}
