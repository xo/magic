# D73. The port may add one page more than the cgo package

Status: Decided. Amends D38.

On 2026-12-09 the maintainers decided that a program built with the port may
grow by at most 4,096 bytes more than D38 measured for the cgo package. The
bound is 999,584 bytes with `-ldflags='-s -w'`, and 1,666,438 bytes without.
Smaller is still better.

The linker gives each segment of a program whole pages of 4,096 bytes. In
v0.10.1 the port was 160 bytes under the bound of D38, and its read-only
segment had 192 bytes left in its last page. `DetectError` (D72) adds about
1 KiB to that segment, so the program grew by one page. Any addition to the
API would have done the same.

`TestPortSize` holds the new bound. It still prints the growth of the
program, so that a change that adds a page shows in its log.
