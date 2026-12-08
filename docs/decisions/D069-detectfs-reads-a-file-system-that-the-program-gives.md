# D69. DetectFS reads a file system that the program gives

Status: Decided. Amended by D71.

On 2026-12-06 the maintainers decided four additions to the API, for v0.10.0.
The project hail asked for them. hail runs the `file` command as an applet
inside its shell, on goroutines. An applet gets its files through an
interface that hail gives, and it must not call a file function of the os
package. hail writes the command line of file itself: the flags, `-f`,
`-F`, `-0`, `-N`, `-n`, the padding, the separator, the statuses and the
messages. magic does not port `file.c`, and its root module takes no
dependency (D14).

## DetectFS

```go
type FileInfo struct {
	Mode fs.FileMode
	Size int64
	Rdev uint64
}

type FS interface {
	Open(name string) (fs.File, error)
	Stat(name string) (FileInfo, error)
	Lstat(name string) (FileInfo, error)
	ReadLink(name string) (string, error)
	Access(name string, mode uint32) error
}

const (
	AccessExecute = 0x1 // X_OK
	AccessWrite   = 0x2 // W_OK
)

func DetectFS(ctx context.Context, fsys FS, name string, opts ...Option) (Result, error)
```

`DetectFS` identifies the file at `name` in `fsys`, as `DetectFile` does in
the file system of the os package. It never calls the os package for the
file. The engine takes the file system in its `Call`, and file_fsmagic and
file_or_fd ask it for each stat, open, link and access. Without one, the
engine asks the os package, as before.

The interface is the one of fsmagic, and not `io/fs`, for three reasons:

1. fsmagic needs `Lstat`, `ReadLink`, the device number of a device and
   access(2). `fs.FileInfo` gives the device number only through `Sys`,
   which differs on each system.
2. An `fs.FS` takes only names that `fs.ValidPath` accepts. file prints
   each name as the caller gives it, such as `/etc/passwd` or `../x`.
3. A struct for the stat keeps the interface small. `Rdev` is `st_rdev` of
   the system, and the engine splits it as the C library of the system
   does.

The maintainers chose a new function over an option of `DetectFile`, so that
`DetectFile` keeps one source of files and its errors do not change.

A file of `FS.Open` that is an `io.ReaderAt` gives the result of
`DetectFile`. A file that is not gives no tail, so the rules that read from
the end of a large file see no data there. `Open` must not block on a FIFO,
because libmagic opens each file with `O_NONBLOCK`.

An error that wraps a `syscall.Errno` is printed with the text of glibc, as
before. An error that wraps `fs.ErrNotExist` or `fs.ErrPermission` with no
errno is printed as ENOENT or EACCES, so that a file system in memory gives
the text of file.

## A file that cannot be opened

For a file that it cannot stat or open, file prints a text as the result,
such as "cannot open \`x' (No such file or directory)" or "regular file, no
read permission". `DetectFile` returns an error for such a file, and keeps
doing so. `DetectFS` returns the text, as libmagic gives it for each form:
`Description`, `MIME` and `Charset` each hold it, and the file has no
extension and no Apple code.

`Result.ContentType` returns that text once when `MIME` and `Charset` hold
the same text, as file prints it with `-i`. A result of a file that can be
read never has the same `MIME` and `Charset`.

Where libmagic returns NULL with no error, a form is "". For example, the
MIME encoding of a broken link is "", and file prints "ERROR: (null)" for it.

## WithErrors and WithUncompressNoReport

```go
func WithErrors() Option
func WithUncompressNoReport() Option
```

`WithErrors` is `MAGIC_ERROR`, the option `-E` of file. Each entry then
returns the error of libmagic, after the prefix "magic: ", where libmagic
reports one, such as "magic: cannot stat \`x' (No such file or directory)".

`WithUncompressNoReport` is `MAGIC_COMPRESS` with `MAGIC_COMPRESS_TRANSP`,
the option `-Z` of file, whose long name is `--uncompress-noreport`. It names
the data inside compressed data, and not the compression. The gate of D48
already asks the oracle with these flags.

## ContentType with WithDecompress

hail found that `file -z -i` prints the type and the encoding of the
compressed data after those of the data inside, such as "text/plain;
charset=us-ascii compressed-encoding=application/gzip; charset=binary".
file_zmagic adds them only with `MAGIC_MIME`, and not with
`MAGIC_MIME_TYPE` or `MAGIC_MIME_ENCODING` alone. With `WithDecompress`, and
without `WithUncompressNoReport`, a detection now asks the engine once more
with `MAGIC_MIME`, and `ContentType` returns that text. `MIME` and `Charset`
do not change. `TestAPIMatchesTheOracle` now compares `ContentType` with the
oracle, with and without `WithDecompress`.

## Three faults of the engine

The gate `TestFSMatchesTheOracle`, in the test module, asks the oracle about
15 kinds of file with 11 sets of flags. It found three faults of the engine,
which `DetectFile` had too:

1. The engine opened a file with `os.Open`, which blocks on a FIFO that has
   no writer. file_or_fd opens with `O_NONBLOCK`, and the engine now does
   so.
2. file_or_fd reads a FIFO until a read gives less than `PIPE_BUF`, and
   prints "writable, no read permission" when it reads nothing. The engine
   read a FIFO as a file.
3. bad_link prints the text of errno after "broken symbolic link to x" with
   `MAGIC_ERROR`. The engine did not.

The public API did not show the first two, because `DetectFile` asks for no
extension or Apple code of a file that is not regular.
