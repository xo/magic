# D72. A DetectError names the forms that failed

Status: Decided. Amends D71.

On 2026-12-09 the maintainers decided that the error of a detection names
each form that failed. hail asked for it after D71.

## Why

With `WithErrors`, a form that fails is "" (D71). libmagic also returns NULL
with no error for some forms, such as the MIME encoding of a broken link,
which file prints as "ERROR: (null)". The port gives "" for NULL too, so a
caller could not tell the two cases apart.

## The error

```go
type Form int

const (
	FormDescription Form = iota
	FormMIME
	FormCharset
	FormExtensions
	FormApple
	FormContentType
)

type DetectError struct {
	Forms []Form
	Errs  []error
}

func (e *DetectError) Error() string
func (e *DetectError) Unwrap() []error
func (e *DetectError) Failed(f Form) bool
```

When one form or more fails, a detection returns its Result with a
`*DetectError`. `Forms` holds each form that failed, in the order of the
constants, and `Errs` holds the error of each at the same index. The text of
a `DetectError` is the text of the first error, as before, so a program that
prints the error prints the same text. `Unwrap` returns `Errs`, so
`errors.Is` and `errors.As` find any of them. A detection whose context is
done still returns `ErrStopped`, and an option that is not valid still
returns its own error.

The maintainers chose an error over a field of `Result`, so that a Result
holds only what libmagic says of the content. The type made a program that
uses magic one page larger, and D73 allows that page.

`TestFSMatchesTheOracle` asks the oracle with `MAGIC_ERROR` for each form, and
holds that a form fails in the port where it fails in libmagic.

## Errors of Windows

On Windows, the engine gave the text of glibc only for an error that is
`fs.ErrNotExist` or `fs.ErrPermission` (D71). It now has a table of the
errors of Windows that a file function gives, such as `ERROR_DIRECTORY`,
which is "Not a directory", and `ERROR_FILENAME_EXCED_RANGE`, which is
"File name too long". Each maps as the C library maps it to an errno. An
error that the table does not hold keeps the text of Windows.
