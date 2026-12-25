# The binary walker

This is the design of the binary walker. The walker comes after the port
(D31), and the port is done. The maintainers answered the questions of the
design with D49 to D52, which the last section lists.

The walker does the work of binwalk. It reads a binary file, such as a
firmware image, finds the files that are embedded in it at any offset, and
extracts them. It can then walk each file that it extracts.

## What binwalk is

The walker follows binwalk-ng (D60). binwalk-ng is the fork of binwalk 3
that is maintained. These facts come from its repository, read on
2026-11-16, when its newest commit was `02835ae0f4`, of 2026-10-31.

1. binwalk 3 is a rewrite in Rust of binwalk 2. ReFirmLabs/binwalk holds it,
   and has had few commits since 2026-05. binwalk-ng forked from it at
   `beda1ffb`, of 2026-05-27, and released 4.0.0 on 2026-09-29. The license of
   both is MIT, the same as the license of the code of magic.
2. binwalk 2 is in Python, and does not use libmagic. Its `core/magic.py`
   says that it replaces libmagic. Its rule files use the format of libmagic,
   with words of its own such as `{invalid}`, `{size:...}` and `{jump:...}`.
3. binwalk-ng has no rule files. Each signature is Rust code in
   `src/formats/`: a list of magic bytes, a parser that reads the bytes at a
   match, and the extractor. The parser accepts or rejects the match. If it
   accepts the match, it gives a description, a confidence and, when it can,
   the size of the embedded file.
4. binwalk-ng reads the whole file into memory before it scans.
5. The samples of binwalk-ng are a submodule of its repository,
   binwalk-ng/binwalk-ng-samples, in `tests/testdata/samples`.

The backlog said that two claims about binwalk were not confirmed. Items 1
and 2 answer them. The claim that binwalk 2 uses libmagic was wrong.

### How binwalk-ng scans

1. A "short" signature is a few bytes that match too often at random, such as
   the magic of zlib or of FAT. binwalk-ng tries a short signature only at
   offset 0, unless the option `--search-all` is set.
2. binwalk-ng puts the magic bytes of every other signature into one
   Aho-Corasick matcher. An Aho-Corasick matcher finds many fixed patterns in
   one pass over the data. It also puts a run of zero bytes into the matcher.
   The run is longer than every run of zeros in a magic.
3. At each match, binwalk-ng runs the parser of that signature. The parser
   gives one of three confidences: low, medium or high.
4. If a match has medium or high confidence and a known size, binwalk-ng
   starts the scan again at the end of that match. It does not look for
   signatures inside a file that it already identified.
5. If the matcher finds the run of zeros, binwalk-ng starts the scan again
   just before the next byte that is not zero. It goes back by the most zeros
   that a magic has before its first byte that is not zero. So the padding of
   a firmware image costs little.
6. After the scan, binwalk-ng sorts the matches by offset. If two matches
   overlap, it keeps the one with the higher confidence. If the confidences
   are the same, it keeps the first one.
7. A match with no known size ends where the next match of medium or high
   confidence starts, or at the end of the file.

### What binwalk does with a match

| Option | What it does |
| --- | --- |
| none | prints the offset and the description of each match |
| `-e` | extracts each match that has an extractor |
| `-M` | extracts, then scans each extracted file, to any depth ("matryoshka") |
| `-c` | carves each match, and each gap between matches, to a file |
| `-a` | tries the short signatures at every offset |
| `-E` | draws a graph of the entropy of the file, in blocks |
| `-y`, `-x` | scans for only these signatures, or for all but these |
| `-l` | writes the results as JSON |
| `-t` | sets the number of threads, which work on separate files |

An extractor is one of two kinds. An internal extractor is Rust code in
binwalk-ng. An external extractor runs a program of the system, such as `7z`
or `sasquatch`. magic runs no outside program (D36). Each format that binwalk
extracts with a program needs Go code in magic, or magic only finds it.

### The formats

binwalk-ng has 115 signatures: the 111 of binwalk 3, and `eva`,
`program_store`, `dlink_fw` and `minifs`. Its own code extracts 53 of them,
12 outside programs extract 23, and it finds the other 39 and does not
extract them. In the tables, "binwalk-ng" means that its own code extracts
the format, a program name means that program extracts it, and "none" means
that binwalk-ng only finds it. A short signature has "(short)" after its
name. The walker extracts every format of binwalk-ng's own code. It
decodes `lzfse` with `compress/lzfse`, reads `rar` with `compress/rar`, and
decodes the chunks of `minifs` with `compress/xz` (D68). It also extracts 21
of the 23 formats of the programs. It does not extract `dmg` and
`linux_kernel`.

Compressed data:

| Signature | Extractor |
| --- | --- |
| `gzip`, `zlib` (short), `bzip2`, `lzma`, `zstd`, `lz4` | binwalk-ng |
| `xz` | binwalk-ng, or `7z` when a stream is not valid |
| `lzfse` | binwalk-ng, with the crate `lzfse`. The walker decodes it with `compress/lzfse` (D68) |
| `compressd` (short) | `7z` |
| `lzop` | `lzop` |
| `arcadyan` (LZMA with the bytes changed), `gpg_signed` (short, zlib inside) | binwalk-ng |

Archives:

| Signature | Extractor |
| --- | --- |
| `zip`, `7zip`, `cpio`, `arj` | `7z`. The walker decodes `arj` with `compress/arj` (D79) |
| `tarball`, `dahua_zip` (a zip file with a changed header) | binwalk-ng |
| `cab` | `cabextract`. The walker reads the folders that are stored, or compressed with MSZIP, LZX or Quantum. It decodes LZX with `compress/lzx`, as one stream over the blocks of a folder, as cabextract reads it (D68), and Quantum with `compress/quantum` (D79) |
| `rar` | binwalk-ng, with the crate `rars` and no password. The walker reads it with `compress/rar`, a port of `rars` (D68). As in binwalk-ng, a link gives no file, and one file that fails makes the extraction fail. The walker stops at a link of RAR 1.5 to 4 with a target of 16 MiB or more, a limit that `rars` does not have |
| `deb` | none |

File systems and disk images:

| Signature | Extractor |
| --- | --- |
| `squashfs` | `sasquatch`, which reads the variants of vendors |
| `cramfs`, `iso9660` | `7z` |
| `apfs`, `efigpt` | `7z`. A hole in a file of APFS has the first blocks of the image, as 7z writes it. A GPT disk with one partition gives the files of an APFS container, and nothing for another file system that 7z opens |
| `jffs2` | binwalk-ng, with the crate `jeffers`. The walker translates the parts of jeffers that binwalk-ng calls. It stops an extraction that decodes more than 256 MiB, a limit that jeffers does not have |
| `yaffs` | `unyaffs` |
| `ubi` | `ubireader_extract_images` |
| `ubifs` | `ubireader_extract_files` |
| `ext`, `fat` (short), `ntfs` | `tsk_recover`, of The Sleuth Kit. The behavior for `ntfs` was found by running tsk_recover 4.15.0 |
| `romfs`, `mbr` (short), `android_sparse` | binwalk-ng |
| `minifs` (TP-Link) | binwalk-ng, with liblzma. The walker decodes its chunks of xz and LZMA with `compress/xz` (D68) |
| `qnx_ifs` | binwalk-ng, with the crate `qnx-ifs`. The walker translates the crate, and decodes UCL with `compress/ucl` (D79) |
| `dmg` | `dmg2img`. The walker only finds it, because dmg2img keeps what it decodes from damaged data (D68) |
| `btrfs`, `logfs`, `luks`, `qcow` (short) | none |

Kernels, boot loaders and the headers of firmware:

| Signature | Extractor |
| --- | --- |
| `uimage`, `trx`, `dtb`, `jboot_sch2`, `wince`, `vxworks_symtab`, `mh01`, `csman` (short), `matter_ota` (short), `autel`, `dms`, `eva`, `program_store`, `srecord`, `srecord_generic` (short) | binwalk-ng |
| `encfw` (short), `encrpted_img` (short), `dlink_tlv`, `dlink_fw`, `dlke`, `shrs`, `dkbs`, `openssl` | binwalk-ng, which decrypts them with keys that are known for each vendor |
| `linux_kernel` | `vmlinux-to-elf`. The walker only finds it |
| `uefi_pi_volume`, `uefi_capsule`, `pchrom` | `uefi-firmware-parser`. The walker uses `walk/internal/uefi`, a port of version 1.16. It decodes EFI and Tiano data with `compress/tiano`, and LZMA with `compress/xz` when the program imports it (D79) |
| `uboot`, `linux_boot_image`, `linux_arm_zimage`, `linux_arm64_boot_image`, `android_bootimg`, `wind_kernel`, `ecos`, `cfe`, `seama`, `tplink`, `tplink_rtos`, `chk`, `dlob`, `packimg`, `binhdr`, `rtk` (short), `jboot_arm`, `jboot_stag` | none |

Images, documents and executables:

| Signature | Extractor |
| --- | --- |
| `png`, `jpeg`, `gif`, `bmp`, `riff`, `svg`, `dxbc` | binwalk-ng, which carves the file at its size |
| `pdf`, `pjl`, `elf`, `pe` | none |

Keys, tables of constants, captures and text:

| Signature | Extractor |
| --- | --- |
| `pem_certificate`, `pem_public_key`, `pem_private_key`, `pcapng` | binwalk-ng, which carves the file |
| `pkcs_der_hash`, `rsa`, `dpapi` (short), `aes_sbox`, `aes_forward_table`, `aes_reverse_table`, `aes_rcon`, `aes_acceleration_table`, `crc32`, `sha256`, `md5`, `copyright` | none |

The last group finds tables of constants of AES, CRC32, SHA-256 and MD5 in
code. A table tells the reader which algorithms a firmware image contains.

## The design

### Three steps

The walker keeps three steps apart, as the backlog says:

1. Find a candidate. One Aho-Corasick matcher finds the magic bytes of every
   format in one pass.
2. Parse the candidate. The parser of the format accepts or rejects it, and
   gives its size when it can.
3. Unpack the match. A compressed stream gives one member. An archive or a
   file system gives a tree of members. A caller can read each member, write
   it to a folder, or walk it again.

A program that only lists what an image holds runs steps 1 and 2. It never
decodes or writes anything.

### The API

The walker is a package, `github.com/xo/magic/walk`. Its main function
returns an iterator, as `docs/API.md` expects:

```go
package walk

// Walk finds the files that are embedded in r, in the order of their offsets.
// With WithDepth, it also walks the members of each match, depth first.
func Walk(ctx context.Context, r io.ReaderAt, size int64, opts ...Option) iter.Seq2[*Entry, error]

// WalkFile opens name and walks it.
func WalkFile(ctx context.Context, name string, opts ...Option) iter.Seq2[*Entry, error]

// WalkBytes walks data, which the caller holds.
func WalkBytes(ctx context.Context, data []byte, opts ...Option) iter.Seq2[*Entry, error]

// Entry is one match.
type Entry struct {
	Format      string     // the name of the signature, as binwalk names it, such as "squashfs"
	Description string     // the text of the parser
	Confidence  Confidence // Low, Medium or High
	Offset      int64      // the offset of the match in its input
	Size        int64      // the bytes that the match covers in its input
	SizeKnown   bool       // false when the match ends at the next match or at the end
	Parent      *Entry     // the match whose member holds this one, or nil
	Member      string     // the name of that member in its parent, or ""
	Depth       int        // 0 for the input itself
}

// Section returns the bytes of the match in its input.
func (e *Entry) Section() *io.SectionReader

// Members returns the members of the match: one for a compressed stream,
// and a tree for an archive or a file system. It is empty for a format that
// the walker only finds.
func (e *Entry) Members(ctx context.Context) iter.Seq2[*Member, error]

// SkipMembers tells Walk not to walk the members of this match.
func (e *Entry) SkipMembers()

// Member is one file, folder or link inside a match.
type Member struct {
	Name string      // a slash-separated path, which Extract cleans
	Mode fs.FileMode // the type and the permissions
	Link string      // the target of a link
	Size int64       // -1 when it is not known before it is read
}

// Open reads the content of a regular member.
func (m *Member) Open() (io.ReadCloser, error)

// Extract writes the members of e under root, inside the limits of opts.
func Extract(ctx context.Context, root *os.Root, e *Entry, opts ...Option) error
```

A caller lists an image like this:

```go
for e, err := range walk.WalkFile(ctx, "firmware.bin", walk.WithDepth(8)) {
	if err != nil {
		return err
	}
	fmt.Printf("%*s%#x %s\n", 2*e.Depth, "", e.Offset, e.Description)
}
```

`Walk` gives a flat sequence of entries, depth first. Each entry points to its
parent. A caller that stops the loop stops the walk, and a caller that calls
`SkipMembers` skips one subtree, as `fs.SkipDir` does for `fs.WalkDir`.

A match with no known size ends at the next match, as in binwalk. So the
walker scans the whole input first. It then removes the overlaps and sets the
sizes, as binwalk does after its scan, and yields the entries in order.

### The options

| Option | What it does | Option of binwalk |
| --- | --- | --- |
| `WithDepth(n)` | walks the members of each match to depth n. The default is 0 | `-M` |
| `WithFormats(names...)` | looks only for these formats | `-y` |
| `WithoutFormats(names...)` | looks for every format but these | `-x` |
| `WithSearchAll()` | tries the short signatures at every offset | `-a` |
| `WithMaxInput(n)` | the most bytes that `Walk` reads into memory | none |
| `WithMaxOutput(n)` | the most bytes that one extraction writes | none |

The gaps between matches (`-c`) and the entropy graph (`-E`) are not options.
A caller finds the gaps from the offsets and sizes of the entries. Entropy is
a separate function, `walk.Entropy(ctx, r, size, block)`, which returns the
entropy of each block. The walker draws no graph.

### The formats are packages

The formats register themselves, as the decoders of D45 do. A program
imports the formats that it needs:

```go
import (
	_ "github.com/xo/magic/walk/format/compressed" // gzip, zlib, bzip2, xz, lzma, zstd
	_ "github.com/xo/magic/walk/format/image"      // png, jpeg, gif, bmp, riff, svg
	_ "github.com/xo/magic/walk/format/squashfs"
)
```

`walk/format/all` imports every format. A format that needs another module
is a module of its own, as `compress/xz` is (D45). A format is a
`walk.Signature`, as a signature of binwalk is a struct of its fields and a
parser:

```go
// Signature is one format that the walker finds, as a signature of binwalk.
type Signature struct {
	Name        string   // the name of binwalk, such as "png"
	Short       bool     // true when the magic matches too often to try past offset 0
	Magic       [][]byte // the fixed bytes that start a candidate
	MagicOffset int      // the offset of the magic of a short signature
	Description string   // the text of the format, for a list of formats

	// Parse accepts or rejects the candidate whose magic is at off in data.
	Parse func(data []byte, off int) (Match, error)
}

func Register(sigs ...*Signature)
```

The formats build only on a system where an `int` has 64 bits, because
binwalk refuses to build on any other system. On a system of 32 bits, the
package `walk` builds and finds no format. A parser gets the whole input and
the offset of the magic, as a parser of binwalk does, and returns `walk.ErrNoMatch` to reject the candidate. The
walker sorts the signatures in the order of `src/magic.rs` of binwalk-ng,
whatever the order of the imports, because that order decides which
candidate the scan tries first. Phase W2 adds the unpacker of a format, which
gives its members.

### How a format is ported

1. A Go file translates the Rust files of one format: the signature, the
   structure and the dry run of the extractor that the parser calls. It opens
   with the notice of binwalk-ng and names those files (D49, D60).
2. The magic, the short flag, the confidence, the size, the offset and the
   text of the description are the same as in binwalk-ng. The gate compares
   them as text.
3. Where binwalk would panic, for a slice out of range or an unwrap of
   nothing, the parser rejects the candidate, and a comment says so. A panic
   stops binwalk on that file, so the gate skips an input where binwalk
   panics.
4. A format that the corpus does not hold gets crafted samples in
   `test/corpus/testdata/walk/`, made for this repository.

### The engine of the port

The walker does not import the engine of the port, so a program that walks
does not carry the compiled rules, about 980 KB (D38). A caller that wants
the answer of libmagic for a match runs it on the section of the match:

```go
r, err := magic.DetectReaderAt(ctx, e.Section(), e.Size)
```

The decoders of `compress/` decode xz, lzma and zstd for the walker. A
decoder of that registry takes a whole buffer and does not say how many bytes
it read, and the walker needs that number, because it is the size of the
match. So the registry has a second kind of decoder, `compress.Stream`, which
decodes the first stream of a buffer and returns its size. `compress/xz` and
`compress/zstd` register one. gzip, zlib and bzip2 need no registry: the
walker decodes them with copies of the inflater and of the bzip2 decoder of
the Go standard library, changed to decode as miniz_oxide and libbz2, the
libraries of binwalk, decode.

The rules of libmagic do not serve as the signatures of the walker. A rule
names a whole file from its first bytes, and it does not give the size of the
file. The signatures of binwalk find a file inside another, and give its size.

### Reading and memory

binwalk reads the whole file into memory, and each parser indexes it as one
slice of bytes. The walker does the same, so that each parser can be a
translation, line by line:

1. `WalkFile` maps the file into memory on the systems that have
   `syscall.Mmap`, so the system reads only the pages that the scan and the
   parsers touch. On the other systems it reads the file.
2. `Walk` reads the bytes of its `io.ReaderAt`, and `WalkBytes` takes a slice
   that the caller already holds.
3. `WithMaxInput` limits what the walker reads into memory, 4 GiB by default.
   A mapped file has no such limit.

The members of a match, in phase W2, are streams. To walk a member, the
walker needs it in memory, up to a limit. A member over the limit is skipped,
and the walker reports an error for it.

### Safety

A hostile image can make a walker use all of the memory, the disk or the
time of the system. The limits hold from the first release:

1. A limit on the bytes that one member and one walk give. A walk stops a
   member at the limit and reports an error.
2. A limit on the ratio of output to input of a decoder, which stops a
   compression bomb.
3. A limit on the depth of a walk. The default depth is 0, and a caller sets
   a larger one.
4. A limit on time. The walk stops when its context is done, between two
   candidates and inside each decoder.
5. `Extract` writes only through an `os.Root`. An `os.Root` refuses a path
   that leaves its folder, so a member named `../../etc/passwd` fails.
6. `Extract` writes no device file. It writes a link only when the target
   stays inside the root, and otherwise writes nothing for it.
7. A hole that an extractor leaves in a file, where binwalk-ng seeks past
   the end, does not count against `WithMaxOutput`. Thus a header of a few
   bytes can declare a file of up to 16 GiB. A `Member` keeps the hole with
   no memory, and `Extract` writes a sparse file. The walk of members reads
   a member into memory with its holes, so `WithMaxInput` limits each
   member that it walks, and a larger member is not walked.

### How it is tested

The walker follows binwalk-ng as the port follows libmagic (D49, D60):

1. `docs/upstream/upstreams.tsv` names the commit of binwalk-ng, and
   `docs/upstream/binwalk-ng.tsv` is the ledger of the commits after its
   fork from binwalk (D25, D26). The checkout is in `upstream/binwalk-ng/`.
2. `test/oracle/build-binwalk.sh` builds binwalk-ng at that commit into
   `test/.binwalk/`, with cargo. It needs the toolchain of Rust. It applies
   the patches in `test/oracle/patches/` first, if any, which fix the bugs
   of binwalk-ng that the walker fixes too (D59). Today there is none, so
   the folder does not exist. binwalk-ng took the last fix, of a loop in
   `extract_dtb`, as `cab270a`.
3. `TestWalkMatchesBinwalk` in `test/diff` runs binwalk on each input with
   `-l -` and `--include=` with the formats that the walker has. It compares
   the offset, the size, the name, the confidence and the description of each
   match with the entries of `WalkBytes`.
4. `TestWalkExtractsAsBinwalk` runs binwalk with `-e`, and compares the
   folder of each match with the members of the walker: the path, the type,
   the bytes, the target of a link and the bit of execution. It covers the
   formats that binwalk-ng extracts with its own code, and the formats that
   it extracts with a program that is installed. `TestWalkQNX` compares images
   of QNX IFS with each compression.
   `TestWalkDecodes` and the tests of
   `walk/format/archive` check them against data that Go makes. The walker
   decodes lzfse with `compress/lzfse` and rar with `compress/rar`, and the
   gate compares them (D68). `TestWalkRAR` writes RAR archives of each version
   and with each option, changes and cuts them, and compares the files with
   binwalk-ng too.
5. `TestWalkRecursesAsBinwalk` walks each input with `WithDepth`, and
   compares the matches of each file inside an extraction with binwalk.
6. `TestWalkSquashFS` makes SquashFS images with mksquashfs, with each
   compression, and compares the files of the walker with what unsquashfs
   writes. binwalk extracts SquashFS with sasquatch, a version of
   unsquashfs. `TestWalkSquashFS3` writes images of SquashFS 1.x, 2.x and
   3.x in Go, and compares the files with what sasquatch writes.
   `TestWalkCramFS`, `TestWalkISO9660`, `TestWalkFAT` and
   `TestWalkEXT` make images with mkfs.cramfs, xorrisofs, mkisofs, mkfs.vfat
   and mkfs.ext4, and compare the files with the tree, and with 7-Zip where
   it is installed. `TestWalkJFFS2`, `TestWalkYAFFS` and `TestWalkUBI` write
   their images themselves, because no tool to make them is installed.
   `TestWalkSevenZip`, `TestWalkLZ4`, `TestWalkLZOP`, `TestWalkCompressd` and
   the tests of `walk/format/archive` check the archives and the compressed
   formats against 7z, cabextract and lz4, or against writers in Go. Each
   test skips when its tool is missing. `compareBinwalk` gives each image that
   these tests make, and damaged copies of it, to binwalk-ng and to the
   walker. `TestWalkARJ`, `TestWalkEFIGPT`, `TestWalkAPFS`,
   `TestWalkDamagedLZMA` and `TestWalkDamagedArchives` make and damage files,
   and compare them with binwalk-ng. `FuzzWalk` in `walk/format/all`
   fuzzes every format.
7. The corpus, from `corpus.Walk`, holds the files of the gates of the port,
   the samples of binwalk-ng, the samples in `test/corpus/testdata/walk/`,
   damaged copies of them, and 200 images. An image holds several of the
   files at random offsets between random bytes, from a fixed seed.
8. Each parser is fuzzed, in a later step. A parser reads hostile bytes, and
   must not panic or read past its limits.

Twelve things of binwalk-ng need care in the gates:

1. binwalk 3 sorted its matches by offset and then by a random identifier,
   so of two matches of the same confidence at one offset, it kept a random
   one. binwalk-ng sorts by offset only, and keeps the order of the scan.
   The gate still asks again, up to three times, when the answers differ.
2. Under load, binwalk can close its list of JSON before its worker logs the
   result, and print an empty list. The client runs it again, up to five
   times.
3. The option `-y` takes many values, and takes the path of the file as one
   more. The client passes the list as `--include=` with an equals sign.
4. binwalk can exit before its worker starts, and then it analyzes and
   extracts nothing. The client logs the JSON to a file, and runs binwalk
   again when the log holds no analysis.
5. The main loop of `-M` exits when its last job ends within the sleep of
   the loop, before it reads the result of that job. So it loses the analysis
   of a small last file, and of the files in it. The client runs binwalk
   with `-e` on one file at a time, and walks the extractions itself, as
   `main.rs` does.
6. sasquatch can stop at another block on another run, more often under
   load, because the timing of its threads decides it. The extraction gate
   runs binwalk-ng again up to six times when the files of an outside
   program differ. It then runs each input that still differs once more,
   alone. When binwalk-ng gives no file, the gate runs
   `sasquatch -ignore-errors`, which does not depend on the threads.
7. On a damaged copy of LZMA data, 7z writes what it decoded before the
   error. The walker does the same with `walk/internal/lzma`, and the gate
   accepts no difference.
8. binwalk-ng gives an xz stream that is not valid to 7z. Without 7z, it
   extracts nothing, and the gate does not compare such a stream.
9. An extraction of binwalk-ng fails when every path that it wrote has a
   length of zero. On btrfs, that is so for an empty folder too, and on ext4
   it is not. The walker does as binwalk-ng on ext4. On a file system such as
   btrfs, the gate does not compare a match that gives only empty files and
   empty folders.
10. binwalk-ng uses rars 0.13.4, and `compress/rar` ports a later version.
    When a damaged header of RAR 2.0 gives a file too large a size,
    `compress/rar` takes the data up to the place where its checksum is
    right, and rars 0.13.4 fails. `TestWalkRAR` counts these archives apart.
11. binwalk-ng prints no analysis for a path that is not valid UTF-8. The
    client renames such a file before it runs binwalk.
12. When 7z cannot open an archive, binwalk-ng runs it again on the data to
    the end of the input, and 7z can extract a later archive. The gate accepts
    this only when the walker gives no file, and counts it.

The gate compares the files of an outside program only when that program
is installed: 7z, sasquatch, cabextract, lzop, unyaffs, ubireader,
tsk_recover and uefi-firmware-parser. The other programs of the
tables have no counterpart in the walker.

## The order of the work

The phases go from what magic already has to the large parsers. The weeks are
for one engineer who knows the port. They are guesses, and the formats of
phase W4 are the least sure.

| Phase | The work | Formats | Weeks |
| --- | --- | --- | --- |
| W1 | the scanner, the iterator, the registry, `Source`, the limits, the oracle of binwalk, and the formats that only need a parser | the images, the keys and tables, `elf`, `pe`, `pdf`, `uimage`, `trx`, `dtb`, `mbr`, `efigpt`, the headers of vendors | 5 to 8 |
| W2 | members, `Extract`, the walk of members, and the decoders that count their input | `gzip`, `zlib`, `bzip2`, `xz`, `lzma`, `zstd`, `zip`, `tarball`, `cpio`, `romfs`, `android_sparse` | 4 to 6 |
| W3 | SquashFS, with the variants of vendors that `sasquatch` reads | `squashfs` | 3 to 6 |
| W4 | the other file systems of firmware | `cramfs`, `jffs2`, `yaffs`, `ubi`, `ubifs`, `iso9660`, `fat`, `ext` | 10 to 20 |
| W5 | the formats that binwalk decrypts or changes, and the rest | `encfw` and the others with keys, `7zip`, `cab`, `lz4`, `lzop`, `uefi_*`, `srecord`, `linux_kernel` | 5 to 10 |

`dmg` and `linux_kernel` stay "find only". D60 added no decoder. D68 lets the
walker use the decoders of `compress/` that exist: `lzfse`, `rar` and the LZX
of `cab` now extract. D79 lets the walker have new decoders. `dmg` stays "find
only", because the walker cannot write the bytes that dmg2img writes from
damaged data. `linux_kernel` does too, because vmlinux-to-elf guesses the
architecture, the tables and the base address of a kernel.

## The answers

The maintainers answered the questions of this design on 2026-11-15. They
were questions 17 to 22 of `docs/PLAN.md`.

| Question | Answer | Decision |
| --- | --- | --- |
| 17. Does the walker follow binwalk 3, with a ledger and an oracle? | Yes. The test module builds binwalk with Rust. CI does not run it (D58). Since D60, the walker follows binwalk-ng | D49, D58, D60 |
| 18. Is the walker a package of this module? | Yes, `github.com/xo/magic/walk` | D50 |
| 19. Does the walker take the names and descriptions of binwalk? | Yes, as they are, so that the oracle compares them as text | D49 |
| 20. Is the API an iterator with `SkipMembers`? | Yes, as this document gives it | D50 |
| 21. Does the walker carry the keys of binwalk? | Yes, in a format package of its own | D51 |
| 22. Which formats come first? | The phases W1 to W5, in the order above | D52 |
