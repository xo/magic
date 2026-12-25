# D79. The walker can have new decoders

Status: Decided. Amends D60. Amends D68.

The maintainers decided on 2026-12-25 that magic can have more encoders and
decoders, such as for ARJ and CAB. The condition is that there is an
implementation that is easy to port to Go, or one in pure Go that magic can
adopt or import. D60 allowed no new decoder in the walker, and D68 allowed only
the decoders that `compress/` had.

## How a decoder comes in

1. A port comes from a source under a permissive license, such as MIT, BSD,
   Apache or 0BSD. The package holds the license, and names the source and its
   version (D29). No code under the GPL or the LGPL is read or copied.
2. A decoder of general use is a package of its own in `compress/`, in the form
   of D61. A decoder that copies how a program treats damaged data stays in
   `walk/internal/`.
3. The root module keeps no `require` line (D14). A decoder that needs another
   module needs a decision of its own.

## The first decoders

| Package | What it decodes | Source |
| --- | --- | --- |
| `compress/ucl` | NRV2B of UCL, for QNX IFS | the crate qnx-ifs 0.2.0 of binwalk-ng, under the MIT license |
| `compress/arj` | the methods 1 to 4 of ARJ | parts of delharc 0.6.1, commit 969e19d9, and of unarc-rs, commit 02e19cc3, both under the MIT license or the Apache license 2.0. magic takes the MIT license |
| `compress/quantum` | Quantum, for CAB files | new code, from the public description at russotto.net/quantumcomp.html |
| `compress/tiano` | the EFI and Tiano compression of UEFI firmware | `Decompress.c` of EDK II, tag edk2-stable202511, commit 46548b1a, under BSD-2-Clause-Patent |
| `compress/xz` | the filters of xz for machine code, and Delta | liblzma, under 0BSD |
| `walk/internal/bcj` | the filters of 7-Zip and xz for the walker | the filter RISCV comes from liblzma, under 0BSD |
| `walk/internal/lzma` | LZMA, LZMA2 and xz, with each byte before a fault, as 7z gives them | new code |
| `walk/internal/uefi` | the files of UEFI volumes, capsules and flash images, as uefi-firmware-parser gives them | uefi-firmware-parser 1.16, commit e202e576, under the MIT license. Its `me.py` has a license of its own, in `LICENSE.me` |
| `walk/format/disk` | the files of APFS, and of NTFS with LZNT1 | new code, with `compress/lzfse` for LZVN. LZNT1 is from the open specification MS-XCA |
