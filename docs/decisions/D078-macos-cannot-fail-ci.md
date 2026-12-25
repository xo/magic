# D78. macOS cannot fail CI

Status: Decided. Amends D12. Amends D53. Amended by D82.

GitHub often has no free runner of macOS. The job then ends before it starts,
and the whole run fails. The option `continue-on-error` does not help,
because GitHub still fails the run. So:

1. The workflow `test.yml`, which runs on a push and on a pull request, has
   no job on macOS.
2. `.github/workflows/macos.yml` tests macOS amd64 and arm64, on the runners
   of D53. A maintainer starts it by hand.
3. The job `cross` of `test.yml` builds and vets for macOS on Linux, so code
   that does not build there still fails CI.

A green run of CI then says nothing about how magic runs on macOS. So run
`macos.yml` before a release. If no runner is free, say in the notes of the
release that macOS is not tested.
