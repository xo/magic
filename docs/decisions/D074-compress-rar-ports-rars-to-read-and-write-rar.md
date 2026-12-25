# D74. compress/rar ports rars to read and write RAR

Status: Decided. Amended by D75. Amended by D76.

In December 2026, a program of the maintainers needed to read and write RAR
archives in pure Go. The Go standard library has no package for RAR. The
source of unrar, a program of RARLAB, is public, but its license does not let
anyone make the RAR compression again from it.

rars is a library in Rust that reads and writes every version of the format,
from RAR 1.3 to RAR 7. It is under the Apache License 2.0.

## The decision

1. `compress/rar` is a port of rars to Go. It uses only the standard library,
   so `go.mod` keeps no `require` line (D14). It follows D61: it does not
   register with `compress`, and magic does not import it, so a program that
   does not import it does not pay for it (D38).
2. The port gives what rars gives:
   - The reader takes and refuses the same archives and files as rars, and
     gives the same bytes. It follows the reading of rars without its salvage
     mode. In one case it lists more: when damage breaks a file that goes on
     in the next volume, the reader can list each piece as a file, where rars
     reports one failure. No piece reads without an error.
   - The writer gives the same bytes as rars with one thread, for each
     version, level and option. It copies the faults of rars too, with a
     comment that names each one. `WriterOptions.Goroutines` packs on several
     goroutines, and the bytes do not depend on their number.
3. The use of memory has a bound. No size that an archive declares makes the
   reader take memory before the data arrives. The memory of PPMd grows in
   pieces of 1 MiB. This makes PPMd about 17% slower, and the maintainers
   accepted it. The writer keeps the packed files in memory up to
   `WriterOptions.MaxMemory`, and in a temporary file after that.
4. Hostile data must not crash the package or make it hang. Each decoder has a
   fuzz test.
5. An error starts with `rar: `, as D61 says, and wraps one of the errors that
   the package exports.

## The source

rars is the fifth upstream in `docs/upstream/upstreams.tsv`, at version
0.13.6, commit `8578e0ae` of github.com/bitplane/rars. Its ledger is
`docs/upstream/rars.tsv`, and its checkout is `upstream/rars/`. The file
`compress/rar/LICENSE` holds its license, and each Go file that translates a
file of rars names it. No code of unrar was read or copied.

`internal/match/log2.go` translates the `log2` of Arm instead, which glibc
uses, because the last bit of its result can change what rars writes. It is
under the MIT license, which the file holds.
