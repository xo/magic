# D70. CI tests magic under TinyGo

Status: Decided. Amends D12.

On 2026-12-06 the maintainers decided that CI builds and tests magic with
TinyGo, for programs such as the applets of hail (D69). The job `tinygo` of
`.github/workflows/test.yml` installs TinyGo 0.45.0 on linux/amd64. Then
it:

1. Runs the tests of the root package, `internal/`, `compress/`, `cfb` and
   `container` with `-stack-size=8MB`.
2. Runs the tests of the modules `compress/xz` and `compress/zstd`. The
   tests of `compress/zstd` use the tag `noasm`, because klauspost/compress
   links assembly that TinyGo cannot read.
3. Builds `cmd/file` for wasip1, wasip2 and js. For wasip2 it builds a
   `.o`, the module before `wasm-tools` makes it a component, so the job
   needs no `wasm-tools`.

The job leaves out `walk`, which needs `os.Root`. TinyGo 0.45 does not have
it.

## What the first runs found

On 2026-12-06, TinyGo 0.45 built `cmd/file` for linux/amd64, wasip1 and js.
Two faults stopped the rest:

1. `internal/engine/access_unix.go` has the build tag `unix` and calls
   `syscall.Access`, which TinyGo does not have on wasip2. The file now has
   the tag `unix && !wasip2`, and wasip2 asks the mode, as Windows does.
2. Three tests of `cfb` failed. The fault was in the test helper that
   writes a Compound File. It assigned the result of a function to an
   element of a slice that the function appends to. Go does not fix whether
   the slice is read before or after the call. gc reads it after, and TinyGo
   reads it before, so TinyGo wrote to the array that append left.

The job runs no test with TinyGo on WebAssembly. Under node, the tests cannot
open `testdata`, and the hosted runner has no runtime of WASI.

## Sizes

On 2026-12-06, TinyGo 0.45 built `cmd/file` to 1,115,584 bytes on
linux/amd64, with `-no-debug`. A program that prints `os.Args` with `fmt`
was 248,240 bytes. For wasip1, `cmd/file` was 1,148,810 bytes, and for js
1,102,713 bytes. The engine also holds about 10 MB of rules in memory after
its first call.
