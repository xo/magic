# Test data of unpack

rars wrote these files, at the commit that `docs/upstream/upstreams.tsv` names.

- `members.bin` holds packed members of made-up data, one record each. `member`
  in `unpack_test.go` gives the fields of a record.
- `golden.txt` holds what rars gives for each case of `TestGolden`: the result,
  the number of bytes and their CRC-32.
