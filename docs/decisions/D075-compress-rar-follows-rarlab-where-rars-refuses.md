# D75. compress/rar follows RARLAB where rars refuses

Status: Decided. Amends D74. Amended by D76.

rars refuses some archives that the program rar of RARLAB writes, and that
the format can hold. The maintainers decided in December 2026 that the writer
of `compress/rar` makes these archives as rar does. D74 holds for everything
else.

## The decision

1. The writer can lock an archive in several volumes. `rar a -v -k` locks each
   volume, and the writer does the same. `rar k` on one volume locks only that
   volume.
2. A recovery record can take from 1 to 1000 percent. rars stops at 100. The
   record has the shape that the formula of rars gives without its limits at
   100 percent.
3. The writer takes only a percentage for a recovery record, because `-rr` of
   rar takes only a percentage: `-rr1m` gives 1 percent. So the package has no
   option for a size.
4. One test may run `rar` to compare the archives, if the program is
   installed. The test skips if it is not. CI does not install it (D58).

## What rar does

These facts come from rar 7.23, and rar 7.30 does the same:

1. It writes 1 to 1000 percent as given. Above 1000, it prints
   `Adjusting -rrN value to 1000.`, but it writes a record of 200 percent.
2. Its record has the same size as the one of the writer, for files from
   1 byte to 4 MB and for 1 to 1000 percent.
3. The parity in the record is the same too. One field is not: the last
   8 bytes of the header of each chunk. rars writes the CRC-64 of the first
   row of parity there, and the writer does the same. rar 7.30 writes a
   running CRC-64 of the headers that it wrote until then, in the order in
   which it wrote them. That order is a detail of the program rar, so the
   writer does not copy it. rar does not check the value. It needs the same
   value in every chunk, with a right CRC-64 of the chunk, and then repairs
   the archives of the writer as well as its own.
