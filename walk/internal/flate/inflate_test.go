//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package flate

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// packBits packs the bits of s, "0" and "1", as deflate reads them.
func packBits(s string) []byte {
	b := make([]byte, (len(s)+7)/8)
	for i, c := range s {
		b[i/8] |= byte(c-'0') << (i % 8)
	}
	return b
}

func TestDamagedData(t *testing.T) {
	t.Parallel()
	const last, fixed, dynamic = "1", "10", "01"
	for _, test := range []struct {
		name        string
		bits        string
		want        string // what binwalk decodes
		sevenZip    string // what 7-Zip decodes
		bad, badFor bool   // whether each one reports a fault
	}{
		{
			// The letter a, 3 bytes from 2 bytes before, and the end.
			name: "distance before the start", bits: last + fixed + "10010001" + "0000001" + "00001" + "0000000",
			want: "a\x00a\x00", sevenZip: "a", badFor: true,
		},
		{
			// The code of the code lengths has the symbols 1 and 18, with 2
			// bits each, so half of it is free. The letter a and the end have
			// 1 bit each, and so has the one distance.
			name: "incomplete code of the lengths",
			bits: last + dynamic + "00000" + "00000" + "0111" +
				"000000" + "010" + strings.Repeat("000", 14) + "010" +
				"01" + "0110101" + "00" + // 97 zeros and a 1
				"01" + "1111111" + "01" + "1001000" + "00" + "00" + // 138 zeros, 20 zeros, a 1 and a 1
				"0" + "0" + "1",
			bad: true, sevenZip: "aa",
		},
	} {
		in := packBits(test.bits)
		got, err := io.ReadAll(NewReader(bytes.NewReader(in)))
		if (err != nil) != test.bad || string(got) != test.want {
			t.Errorf("%s: expected %q and a fault %t, got: %q, %v", test.name, test.want, test.bad, got, err)
		}
		got, err = io.ReadAll(NewSevenZipReader(bytes.NewReader(in)))
		if (err != nil) != test.badFor || string(got) != test.sevenZip {
			t.Errorf("%s: expected %q and a fault %t from 7-Zip, got: %q, %v", test.name, test.sevenZip, test.badFor, got, err)
		}
	}
	var corrupt CorruptInputError
	if _, err := io.ReadAll(NewSevenZipReader(bytes.NewReader(packBits(last + "11")))); !errors.As(err, &corrupt) {
		t.Errorf("expected a CorruptInputError, got: %v", err)
	}
}
