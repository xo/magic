# D81. CI runs the tests of four more targets

Status: Decided. Amends D12.

The job `cross` of CI builds and vets 16 targets that have no runner, and runs
nothing on them. On 2026-12-25 the maintainers decided that CI also runs the
tests of four of them. This answers question 34.

The job `emulate` of `.github/workflows/test.yml` runs on linux/amd64. It tests
the root module, `compress/xz` and `compress/zstd` for these targets:

| Target | What runs the tests |
| --- | --- |
| linux/386 | the runner itself |
| linux/arm | QEMU, an emulator of other processors |
| linux/s390x | QEMU |
| js/wasm | Node, with `go_js_wasm_exec` of Go |

linux/386 and linux/arm have words of 32 bits. linux/s390x is the only target
of the four that stores the high byte of a number first.

Only linux/386 runs the tests of `compress/rar`, which are too slow in an
emulator. The packages in `compress/rar/internal` run on each target.

The formats of `walk` build only for targets of 64 bits. So their tests run on
linux/s390x and js/wasm, but not on linux/386 and linux/arm.

On a machine with 16 processors, the four targets took between 1 and 3 minutes
each on 2026-12-25, at the same time.
