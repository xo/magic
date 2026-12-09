# D71. A Result keeps the forms that libmagic finds, and WithLimit takes 0

Status: Decided. Amends D69. Amended by D72.

On 2026-12-09 the maintainers decided two changes for v0.10.1. hail asked
for both after it moved its applet `file` to `DetectFS` (D69).

## A form that fails does not stop the others

libmagic finds each form with a call of its own, and a call fails on its
own. With `-E`, file prints "inode/symlink" for the MIME type of a broken
link, and an error for its description. Before, a detection returned only
the error when one form failed.

A detection now finds each form. A form that fails is "", and the call
returns the Result with the first error. A caller that wants the forms that
worked reads the Result when the error is not nil. The call still returns
an empty Result when its context is done, or when an option is not valid.
With an error, the rules of `WithExtraRules` do not run.

## WithLimit takes 0

`file -P bytes=0` reads no bytes, so content that is not empty is "empty".
`WithLimit(0)` now does the same, and only a negative limit is an error. In
the engine, a `Limit` of 0 is still the default, and a negative `Limit` reads
no bytes. The oracle cannot set `bytes_max`, so `TestLimitZero` holds the
answers, which libmagic gave with `file -P bytes=0`.

## What the maintainers did not change

The maintainers kept the rule of D69 that a file that is not regular, or that
cannot be opened, has no extension and no Apple code. With `--extension` or
`--apple`, fsmagic names no kind of file. Since commit 5eff9dd8 of file
(2019), it also does not count the kind as a match. So libmagic reads the
content of every file, and a folder gives "cannot read \`d' (Is a
directory)". The engine copies this, and `TestFSMatchesTheOracle` holds it.
The API does not put that text in `Extensions` or `Apple`, which hold codes.

## Faults that hail found

1. `compress/xz` did not build for a system of 32 bits, because it put a
   constant of 4 GiB in an `int`. The job `cross` of CI built only the root
   module. It now builds and vets the root module, `compress/xz` and
   `compress/zstd` for each target that has no runner.
2. On a system that is not Unix, the text of an error was the text of the
   system, such as the text of Windows for a missing file. It is now the
   text of the C library, as file prints it.
3. The major and minor numbers of a device were wrong for large numbers on
   NetBSD, OpenBSD, DragonFly, illumos, AIX and Android. Each now has the
   macros of its C library.
