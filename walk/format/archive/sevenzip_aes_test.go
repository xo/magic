//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package archive

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xo/magic/walk"
)

// TestSevenZipSample extracts a sample with 7zAES, a salt and the password that
// binwalk-ng gives to 7z. test/diff compares its files with 7z.
func TestSevenZipSample(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "corpus", "testdata", "walk", "7zip-aes-1.bin"))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var got []string
	for e, err := range walk.WalkBytes(context.Background(), b, walk.WithFormats("7zip")) {
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for m, err := range e.Members(context.Background()) {
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			r, err := m.Open()
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			content, err := io.ReadAll(r)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			got = append(got, m.Name+" "+string(content))
		}
	}
	exp := []string{"a.txt " + strings.Repeat("a line of text\n", 20)}
	if !slices.Equal(got, exp) {
		t.Errorf("expected %q, got: %q", exp, got)
	}
}

// TestSevenZipAESProps holds which properties of 7zAES the walker takes.
func TestSevenZipAESProps(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		props    string
		power    byte
		salt, iv string
		ok       bool
	}{
		{props: ""},
		{props: "\x13", power: 0x13, ok: true},
		{props: "\x13\x00"},
		{props: "\x53"},
		{props: "\x53\x00", ok: false},
		{props: "\x53\x00i", power: 0x13, iv: "i", ok: true},
		{props: "\x53\x01ij", power: 0x13, iv: "ij", ok: true},
		{props: "\x93\x10sa", power: 0x13, salt: "sa", ok: true},
		{props: "\xD3\x01sij", power: 0x13, salt: "s", iv: "ij", ok: true},
		{props: "\xD3\x01sijk"},
		{props: "\xD3\xFF" + strings.Repeat("s", 16) + strings.Repeat("i", 16), power: 0x13, salt: strings.Repeat("s", 16), iv: strings.Repeat("i", 16), ok: true},
	} {
		power, salt, iv, ok := szAESProps([]byte(test.props))
		got, exp := fmt.Sprintf("%d %q %q %t", power, salt, iv, ok), fmt.Sprintf("%d %q %q %t", test.power, test.salt, test.iv, test.ok)
		if ok != test.ok || ok && got != exp {
			t.Errorf("%q: expected %s, got: %s", test.props, exp, got)
		}
	}
}

// TestSevenZipAESLimits holds that data of a size that AES does not have
// fails, and that the keys of an archive have one limit on the work.
func TestSevenZipAESLimits(t *testing.T) {
	t.Parallel()
	coder := &szCoder{id: szIDAES, props: []byte{4}}
	for _, test := range []struct {
		in, size int
		ok       bool
	}{{0, 0, true}, {16, 16, true}, {16, 3, true}, {16, 17, false}, {15, 15, false}, {48, 33, true}} {
		var keys szKeys
		var out bytes.Buffer
		err := keys.decode(coder, [][]byte{make([]byte, test.in)}, test.size, &out)
		if (err == nil) != test.ok || test.ok && out.Len() != test.size {
			t.Errorf("%d bytes for a size of %d: expected ok %t, got: %d bytes, %v", test.in, test.size, test.ok, out.Len(), err)
		}
	}
	keys := szKeys{rounds: szMaxRounds - 3<<10}
	for i := range 6 {
		_, ok := keys.key(10, binary.LittleEndian.AppendUint32(nil, uint32(i)))
		if ok != (i < 3) {
			t.Errorf("key %d: expected %t, got: %t", i, i < 3, ok)
		}
	}
	if _, ok := keys.key(10, []byte{0, 0, 0, 0}); !ok {
		t.Error("expected the first key again, got none")
	}
	if _, ok := new(szKeys).key(25, nil); ok {
		t.Error("expected no key for a power of 25, got one")
	}
}
