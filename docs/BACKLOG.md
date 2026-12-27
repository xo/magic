# Backlog

This document holds the work that is known and not done. Each item names
where it came from.

On 2026-09-27, the repository had no open issue, no pull request, open or
closed, and no `TODO` or `FIXME` comment. Every item below came from the CI
history, from the code or from the work that set up D15.

When you finish an item, remove it. If an item needs a decision, it becomes
an open question at the end of `docs/PLAN.md`, and the answer becomes a file
in `docs/decisions/`.

The cgo package and its archives left with the switch (D47), and with them
the items about the archives, the build script and the handle. The binary
walker is next (D31).

## The tests

10. `TestOracle` compares MIME types only with the `file` on `PATH`. The test
    module compares every output with the oracle, so this is a quick check,
    and not the gate.
38. The tests cover 25% of the statements of `internal/engine/elf.go`,
    because the corpus holds almost no ELF file. Make ELF files with notes,
    sections and core dumps, and add them to the corpus. Source: the report of
    the coverage of 2026-12-25.

## The port

Phases 2 to 4 found these. None of them changes an answer of the gates.

11. The decoders of Go for bzip2 and zstd do not find each fault of damaged
    data that the libraries of C find. The decoder of zstd rejects some blocks
    that libzstd accepts, so the port prints "zstd error 20" where libzstd
    finds a wrong checksum and prints 22. `compress/bzip2` differs on a few
    Huffman tables. `TestPortMatchesTheOracle` lists these answers apart, and
    `TestDamagedMatchesTheOracle` bounds them. The answers for gzip and zlib
    are the same. Only decoders of our own would close the rest.
15. For xz and lzma data that is cut short, the port can lack the last symbol
    that liblzma gives. When the cut is in a chunk of LZMA2 that continues an
    earlier chunk, it can lack more of that chunk, which holds at most 2 MiB.
    The module that decodes the data holds these bytes back. For damaged
    data and a limit that a program sets, the port can print "unxz error 9"
    where liblzma stops at the limit before the damage, because the module
    reads ahead.
39. The port gives an error for three forms of a regular expression that glibc
    accepts: `a)`, `(a|b){2}*` and `[a-Z]` with the flag `/c`. No rule of file
    uses them. Source: D44.

## The packages for ivy

18. No test reads a MOBI book that Mobipocket or KindleGen wrote, or a CHM
    file that the compiler of Microsoft wrote. A test reads a book that
    calibre wrote with PalmDOC. calibre read the book with HUFF/CDIC that the
    tests wrote. The limit of 64 phrases that hold one another, in
    `compress/huffcdic`, is not measured on a book of Mobipocket. Source: D61.
20. No test reads LZX DELTA that a program of Microsoft wrote. The tests of
    `compress/lzx` read the two examples of [MS-PATCH] and the data of their
    own encoder. Source: D61, D80.
22. No test of `cfb` reads a document with a thumbnail, or an encrypted
    document, that Office wrote. The tests read a thumbnail and an encrypted
    document that LibreOffice wrote. Source: D62.
23. `cfb` does not decode the text of the code pages with two bytes for a
    character: 932, 936, 949 and 950. Such a string keeps its bytes, and the
    program converts them. Source: D62, D80.
26. The walker extracts `lzfse` with `compress/lzfse` (D68). It does not
    extract `dmg`, because dmg2img writes what it decodes from damaged
    chunks, and its build on Arch has no lzfse (D68). Source: D63, D68.
27. No test of `container` reads an XPS document of the XPS Document Writer,
    an APK of the Android Gradle plugin or an AZW3 book of KindleGen. The
    tests read books of calibre and an encrypted file of LibreOffice.
    Source: D65.

## RAR archives

28. No old `rar` tested the lock of RAR 1.3 to 4.x. rar 7.30 refuses to change
    locked archives of RAR 1.5 to 4.x that `compress/rar` writes. It changes no
    archive of RAR 1.3 at all. Source: D75.
30. No test reads the streams and the access control lists that
    `compress/rar` writes with rar on Windows. rar on Linux skips them.
    Source: D76.
31. A solid archive of RAR 1.3 or 1.5 at level 5, or at the default level, can
    hold a file that no program can unpack. The writer copies this fault of
    rars. rars still had it at commit `a88793b9` on 2026-12-25. When rars fixes
    it, port the fix. Source: D74.
32. No test makes the writer use distances over 4 GiB, which RAR 7 has. The
    writer needs about 22 GiB of memory for them. The reader was tested on
    2026-12-25 with an archive of rar 7.30. Source: D74.
34. `compress/rar` skips the blocks of RAR 2.x for the streams and the access
    control lists of NTFS. No sample or public description of them was found.
    Source: D76.
35. If the checksums of the sectors in a recovery record of RAR 2.0 to 4.x are
    damaged, `Repair` can fail where rar works. Source: D76.
37. With `WriterOptions.Goroutines`, some work of `compress/rar` still runs on
    one goroutine: the match search of RAR 5 and 7 from level 3, single files
    and solid archives of RAR 1.3 to 2.0, the encryption, the checksums and the
    recovery record. rars searches the matches of RAR 5 on several threads
    (`shared_tree.rs`), with the same bytes. One program file in RAR 2.9 at
    level 1 or 3 can take up to 20% longer with two goroutines. hail packed a
    text of 36 MB in RAR 5 at the default level: 20.3 seconds with 1 goroutine
    and 14.6 with 16 processors. rar 7.30 took 9.1 and 1.5 seconds.
    Source: D74, and the session of hail on 2026-12-27.
42. `WriterOptions` has no limit on the memory that the goroutines take.
    `MaxMemory` does not count it, and the documentation gives no number. hail
    estimates 16 MB for each goroutine, and 8 times the size of the file that
    it packs. No test of magic measured this. hail picks the number of
    goroutines from the free memory. Source: the session of hail on
    2026-12-27.
43. `WriterOptions.Filter` cannot turn off one kind of filter and keep the
    automatic choice of the others, as the switches `-mcd-` and `-mce-` of rar
    do. `FilterNone` turns off all of them. Source: the session of hail on
    2026-12-27.
44. A solid archive of RAR 5 takes only `FilterAuto` and `FilterNone`. The
    other kinds give `ErrOption`. Source: the session of hail on 2026-12-27.
45. `CodingPPMd` has no option for the order and the memory of the model, as
    the switch `-mc10:40t` of rar has. Source: the session of hail on
    2026-12-27.

## More archive formats

On 2026-12-26 a maintainer decided to port none of these now. D79 holds the
rules for a new decoder.

40. magic names an ACE archive, but nothing in `compress/` reads or writes one.
    The sources, as their own documents describe them on 2026-12-26:
    - `github.com/droe/acefile`, in Python, under the BSD 2-clause license. It
      reads ACE 1.0 and 2.0 with every mode, passwords and volumes, and it
      writes nothing. `github.com/droe/acefile-testdata` holds test archives.
    - `github.com/seb3773/ace-c`, in C, under the text of the BSD 2-clause
      license, which names no copyright holder. It reads and writes ACE 1.0 and
      2.x. Its author disassembled the closed programs of ACE, and the
      repository holds copies of them. Before a port, a maintainer must decide
      if this origin is acceptable.
    - `github.com/mkrueger/unarc-rs`, in Rust. Its reader of ACE comes from
      acefile.
    - `github.com/mgvs/go-unace`, in Go, is not a candidate. The Public UnAce
      Licence does not allow its code in a program that makes ACE archives.
41. If magic needs a full set of decoders for old archives, consider a port of
    all of `github.com/mkrueger/unarc-rs`, which is under the MIT license or
    the Apache license 2.0. It reads formats that magic does not decode, such
    as LHA, ZOO, ARC, HA, UC2, SQZ, HYP and the disk images of the Amiga and
    the Commodore 64. It only reads, so each encoder needs another source.
    `compress/arj` already ports a part of it (D79).

## The binary walker

The maintainers want magic to do the work of binwalk too: walk a binary file,
such as a firmware image, find the files that are embedded in it at any
offset, and extract them. It comes after the port of libmagic is finished
(D31). `docs/WALKER.md` is its design, with the formats of binwalk-ng.

Phases W1 to W5 of D52 ported the 111 signatures of binwalk 3, in the
packages under `walk/format/`. D60 moved the walker to binwalk-ng, the fork
that is maintained, with its 114 signatures and its fixes, and with no new
decoder. D68 lets it use the decoders of `compress/` that exist, and D79 lets
it have new ones. The walker extracts every format that binwalk-ng extracts
with its own code, and 22 of the 24 formats that it extracts with programs.
binwalk-ng added `minifs` on 2026-11-20, its 115th signature. The three gates
in `test/diff` give the same matches, files and walks as binwalk-ng on 2559
inputs, except for the cases that `docs/WALKER.md` lists. A test for each file
system and archive compares its files with a tool or with the tree that made
it. These are left:

1. The walker finds `dmg` and `linux_kernel` and does not extract them.
   dmg2img keeps what it decodes from damaged data, so the walker cannot write
   its bytes (D68). vmlinux-to-elf guesses the architecture, the tables and the
   base address of a kernel, and its code is under the GPL. To write the same
   file, the walker needs each of these guesses.
2. A GPT disk with one partition. 7z opens the partition as an archive, and
   writes its files. The walker does so for APFS. For another file system that
   7z opens, it writes nothing.
3. sasquatch skips a file whose data it cannot decompress, or stops, as the
   timing of its threads decides. When binwalk-ng gives no file, the gate
   compares with `sasquatch -ignore-errors`, which always gives the same files.
   On damaged tables of SquashFS 4.0, about 1 in 65 changed bytes still gives
   other files. Most of these are values of xattrs, or memory that sasquatch
   did not set.
4. In ZIP, the walker decodes only the methods stored and deflate. 7z decodes
   more, such as BZip2, LZMA and Deflate64. The walker writes an empty file for
   them. In 7-Zip, it has no Deflate64, and in xz no filter RISC-V. Of 2000
   copies of the ZIP samples with up to 3 damaged bytes, 1 gives other files
   than 7z.
5. cabextract searches the carved file for every cabinet, so on the run
   over the data to the end of the input it can extract a later cabinet
   into the folder of a damaged one. The walker reads only the cabinet at
   the offset. Some checks of the header in libmspack, such as on
   `cbCabinet`, are not known. 7z does the same: when it cannot open an
   archive, it can extract a later one. The extraction gate counts these
   apart. With cabextract, 9 of 480 damaged copies of the cab samples differ.
6. No tool that makes JFFS2, UBI, UBIFS, YAFFS or romfs images is installed,
   so the tests write these images in Go. dmg2img is not installed. CI has none
   of the programs, so these tests skip there.
7. `FuzzWalk` in `walk/format/all` fuzzes every format with the walk of
   members. On 2026-12-25, 45 runs of 50 seconds made 953,455 calls, and found
   no panic and no input over 5 seconds. Give it the flag
   `-fuzzminimizetime 1x`. Without it, the fuzzer spends most of its time on
   making its new inputs smaller. CI runs only its seeds.
8. Under a heavy load, binwalk-ng can exit before its worker starts. The
   clients retry, and the extraction gate runs each input that differs once
   more, alone, but not without limit.
9. delink tries the keys of the format DLK in the order of a HashMap of
   Rust, which is random, and the walker in the order of their names.
10. binwalk-ng uses rars 0.13.4, and `compress/rar` ports a later version.
    When a damaged header of RAR 2.0 gives a file too large a size, the
    walker extracts the archive and binwalk-ng does not. `TestWalkRAR` counts
    these apart. When binwalk-ng updates rars, remove `endsEarly` from the
    test.
11. APFS was not compared with 7z on a container with a real snapshot, on a
    sealed system volume, or on blocks other than 4096 bytes.
12. The walker extracts a UEFI image with LZMA data only when the program
    imports `compress/xz`. `walk/internal/lzma` could remove this limit.
13. No test reads an NTFS image that Windows made, or damaged NTFS images with
    records of 4096 bytes. New kinds of damage can still show a difference from
    tsk_recover.

Before the work started, on 2026-11-15, the three models of the plan said
this:

1. Do not run the whole rule engine at every byte. Collect the fixed bytes of
   each signature into one matcher for many patterns, such as Aho-Corasick,
   and run the engine only where it finds a candidate. All three models said
   this.
2. Keep a signature set for the walker. The rules of libmagic name a whole
   file, and the signatures of binwalk find a file inside another. Gemini Pro
   suggests translating the signatures of binwalk 2 into the rule format, so
   that one engine reads both. Gemini Pro also said that binwalk 2 uses
   libmagic inside. That is wrong: binwalk 2 replaces libmagic with code of
   its own. binwalk 3 is a rewrite in Rust under the MIT license, and its
   signatures are code, not rules. `docs/WALKER.md` gives the details.
3. Keep three steps apart: find a candidate, find where it ends, and extract
   it. A match does not say how long the embedded file is, so each format needs
   code that finds its end.
4. Work from an `io.ReaderAt`, and stop when a `context.Context` is cancelled.

The formats, from easy to hard:

| Group | Formats | Work |
| --- | --- | --- |
| In the standard library | gzip, zlib, bzip2, zip, tar, ELF headers | find the end, then extract |
| Simple headers | uImage, cpio, common images such as PNG, JPEG and GIF | a small parser each |
| Outside the standard library | xz, raw LZMA, zstd | the packages of D28 |
| Firmware file systems | SquashFS, CramFS, JFFS2, UBIFS | a large parser each. SquashFS has vendor variants. Gemini Pro names `github.com/sylabs/squashfs`, and knows no library for the other three |

Safety limits are needed from the first release: limits on the size of the
output, on the ratio of compression, on the depth of recursion and on time, a
check that no path leaves the output folder, and no device files or links that
point out of it.

The estimates, in engineer-weeks for one experienced Go engineer, after the
port:

| Source | Weeks |
| --- | --- |
| Gemini Pro | 6 to 11, without parsers for CramFS, JFFS2 and UBIFS |
| DeepSeek Pro | 9 to 14 |
| OpenAI Pro | 36 to 76, of which the firmware file systems are 18 to 40 |
| The plan | 23 to 48: scanning 5 to 9, common extraction 5 to 8, SquashFS 3 to 6, CramFS, JFFS2 and UBIFS 10 to 25 |

The maintainers answered the questions of the design with D49 to D52: the
walker follows binwalk 3 with an oracle, it is the package `walk`, it carries
the keys of binwalk, and it is built in the phases W1 to W5. The license of
binwalk is MIT, so its signatures are translated with its notice.
