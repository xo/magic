# D76. compress/rar has the capabilities of rar

Status: Decided. Amends D74. Amends D75.

On 2026-12-25 the maintainers decided that `compress/rar` does what the
program rar of RARLAB does with an archive, and not only what rars does.

## The decision

1. Where rars has a feature, the package gives the bytes of rars, as D74
   says. Where rars has none, or refuses, the package gives what rar 7.30
   gives, as its archives show. The list below names each case where the bytes
   differ from rars.
2. The package handles archives, and a program handles files. So the package
   does not select files, make the names of volumes, ask for a password, or
   write to a directory.
3. No source code of unrar or rar is read or copied, and nobody takes the
   programs apart. The archives that they write are the source, and the public
   description of the format.

## Where the bytes differ from rars

1. In RAR 1.5 to 4.x, a name that is not ASCII gets the field for Unicode.
   Without it, rar shows a wrong name. For a name with a character over
   U+FFFF the field holds only UTF-8, because rar on Linux cannot read the
   other form.
2. In RAR 2.9 to 4.x, a time with an odd second or a fraction gets the record
   of the exact times. A file with a comment does not, because rar then reads
   the times wrong. This holds for a copy that gets a comment too.
3. In volumes of RAR 2.9 to 4.x, a filter by name, PPMd and "no filter" do
   what they say. rars refuses the first two there, and ignores the third.
4. `Writer.Copy` keeps the packed data of a file where rars packs it again:
   in an archive with a password before RAR 2.9, and in a solid archive
   before the first change.
5. In RAR 5 and 7, the headers of the recovery record and of the quick-open
   record have the flag 0x4, as rar writes it. The flag tells a program to
   drop the block when it changes the archive. Without it, rar keeps the old
   recovery record, and `rar t` then reports that the record is corrupt.
6. In RAR 1.5 to 4.x, the header of a file with a comment ends in three more
   bytes. They make the checksum of the header right for the whole header too.
   Without them, rar 7.30 reports errors, also for an archive of RAR 2.02. A
   copy keeps an old header as it is, unless it gets a new comment.

## How a program changes an archive

A program writes a new archive. `Writer.Copy` takes a file from the old one
with its packed data, its header and the blocks that belong to it.
`Writer.CopyHeader` also changes the name, the times, the attributes, the
owner, the comment or the target of a link. `Reader.WriterOptions` gives the
options of the old archive. These rules hold:

1. In a solid archive, the files before the first change stay as they are. The
   Writer packs the files after it again, as rar does. In RAR 2.0 to 4.x, a new
   file after the copied files goes on from their data. If the Writer cannot
   tell the exact state of the stream, the new file starts a new stream.
2. The Writer does not copy between RAR 1.3, RAR 1.5 to 4.x, and RAR 5 and 7.
   The program must unpack the file and pack it again.
3. An encrypted file keeps its password, so an archive can hold two.
4. The Writer does not look at the lock. The program looks at `Reader.Locked`.
5. The recovery record stays, as in rars. rar drops it unless it gets `-rr`.

## How a program repairs an archive

`Repair` uses the recovery record, as `rar r`. If there is none, or the damage
is too much for it, it makes a new archive from the headers that are good.
`CreateRecoveryVolumes` and `RepairVolumes` do what `rar rv` and `rar rc` do.
A report tells whether checksums confirm the result. In these cases the
package differs from rar:

1. It keeps the program before an archive, and makes the damaged parts of a
   recovery record again.
2. It leaves out a file whose data is cut off. rar keeps the piece.
3. It refuses recovery volumes that cannot give the right bytes back. rar
   writes such volumes for some sets with encrypted headers of RAR 2.9 to 4.x.
4. If the name of a set ends in a digit, some names of recovery volumes get a
   `_` before the numbers. rar cannot read its own names in that case.
5. It makes an archive of RAR 2.9 to 4.x with encrypted headers again from its
   good headers. rar does not. The salt before each header is the same in the
   whole volume, so one good salt is enough.

## How a program reads volumes that arrive in pieces

`VolumeMap` is a port of the volume map of rars. It tells where each byte of a
set of volumes belongs, if the files are stored without packing. The pieces
can arrive in any order. `MappedFile.Open` decrypts and checks the data that
the program put together. The mapped extraction of rars writes to a
directory, so it is left out.

## What rar 7.30 does

1. A solid group starts at a file without the flag of a solid file. The main
   header stays solid. `-ms` stores a file, and the stream goes on after it.
2. Each volume has a quick-open record of its own headers. Unless `-qo+` is
   given, the record has only files with more than 4096 packed bytes.
3. The program of a self-extracting archive counts toward the size of the
   first volume, and the recovery record protects it.
4. The owner of a file is in record 6 of the header in RAR 5, and in a
   service `UOW` after the file in RAR 2.9 to 4.x. A stream of NTFS is in a
   service `STM`, and the access control list in a service `ACL`.
5. `rar x -ow` gives the target of a symbolic link mode 0777, if the link has
   an owner and the archive is RAR 2.9 to 4.x. It does so with its own
   archives too.
6. `rar t` counts an error if the checksum of a file header with a comment does
   not match the whole header. When rar changes an archive of RAR 1.5 to 4.x,
   it drops the comments of the files.
7. The number of recovery volumes for a percentage is rounded up. `rar r` and
   `rar rv` do not take RAR 1.3.
8. rar does not encrypt the data of a recovery record of RAR 2.9 to 4.x, also
   with encrypted headers. It cannot use a record with encrypted data.
