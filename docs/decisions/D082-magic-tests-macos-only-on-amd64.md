# D82. magic tests macOS only on amd64

Status: Decided. Amends D53. Amends D78.

GitHub never has enough runners of macOS on arm64, which is Apple silicon. On
2026-12-26 the maintainers decided that no workflow uses one. So:

1. `.github/workflows/macos.yml` tests macOS amd64, on `macos-15-intel`. It has
   no job for macOS arm64. A maintainer still starts it by hand (D78).
2. The job `cross` of `test.yml` still builds and vets for macOS arm64 on Linux.

Nothing runs magic on Apple silicon any more. Say so in the notes of each
release.
