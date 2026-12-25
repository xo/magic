package diff

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
	"github.com/xo/magic/walk"
)

// sevenZipAdd makes an archive of the folder src with 7z, and returns its
// bytes.
func sevenZipAdd(t *testing.T, src string, args ...string) []byte {
	t.Helper()
	arc := filepath.Join(t.TempDir(), "a.7z")
	cmd := exec.Command("7z", append(append([]string{"a", "-bd", "-snl"}, args...), arc, ".")...)
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("7z a: %v: %s", err, out)
	}
	b, err := os.ReadFile(arc)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return b
}

// TestWalkSevenZipAES makes encrypted 7-Zip archives with 7z, and compares
// the files of the walker with those of binwalk-ng. binwalk-ng gives 7z a
// password of two apostrophes, so an archive with this password extracts, and
// another one gives what the wrong key gives. It skips without 7z.
func TestWalkSevenZipAES(t *testing.T) {
	t.Parallel()
	bw := oracle.OpenBinwalk(t)
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	src := filepath.Join(t.TempDir(), "src")
	makeSevenZipTree(t, src)
	// With the wrong key, the target of a link has random bytes, which can be
	// a path that 7z does not take. So this tree has no link.
	plain := t.TempDir()
	rng := rand.New(rand.NewPCG(5, 6))
	for i := range 6 {
		b := make([]byte, []int{0, 1, 16, 33, 5000, 70000}[i])
		for j := range b {
			b[j] = byte(rng.IntN(9))
		}
		if err := os.WriteFile(filepath.Join(plain, fmt.Sprintf("f%d.exe", i)), b, 0o644); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	for _, method := range []string{"Copy", "LZMA", "LZMA2", "Deflate", "BZip2", "PPMd"} {
		for _, password := range []string{"''", "secret"} {
			// With the wrong key, a decoder gets random data. How much 7z
			// writes before its decoder sees the error depends on the data,
			// which is different in each archive of 7z.
			tree := src
			if password == "secret" {
				if method != "Copy" {
					continue
				}
				tree = plain
			}
			for _, flags := range [][]string{{"-mhe=off"}, {"-mhe=on"}, {"-ms=off"}, {"-mf=BCJ2"}} {
				t.Run(fmt.Sprintf("%s-%s-%s", method, password, flags[0][1:]), func(t *testing.T) {
					t.Parallel()
					b := sevenZipAdd(t, tree, append(slices.Clone(flags), "-m0="+method, "-p"+password)...)
					in := corpus.Input{Name: t.Name(), Data: append(bytes.Repeat([]byte{0xFF}, 99), b...)}
					if msg := extractCompare(bw, t.TempDir(), 0, in, []string{"7zip"}); msg != "" {
						t.Error(msg)
					}
					// The gate accepts an extraction that fails in both.
					if password == "''" {
						if got := walkOne(t, b, "7zip", 0x777); len(got) < 15 {
							t.Errorf("expected the files of the tree, got: %q", got)
						}
					}
				})
			}
		}
	}
}

// TestWalkSevenZipRISCV makes 7-Zip archives of code of RISC-V with 7z and the
// filter RISCV, and compares the files of the walker with what 7z writes. It
// also adds the position of the start to the properties of the filter, which
// the command line of 7z cannot set. It skips without 7z.
func TestWalkSevenZipRISCV(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	src := t.TempDir()
	code := riscvCode()
	for name, b := range map[string][]byte{
		"all.bin":   code,
		"odd.bin":   code[1 : len(code)/3+7],
		"tiny.bin":  code[:7],
		"tiny8.bin": code[:8],
	} {
		if err := os.WriteFile(filepath.Join(src, name), b, 0o644); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	}
	for _, method := range []string{"LZMA2", "LZMA", "Copy"} {
		for _, solid := range []string{"on", "off"} {
			b := sevenZipAdd(t, src, "-m0="+method, "-mf=RISCV", "-ms="+solid, "-mhc=off")
			if !bytes.Contains(b, []byte("\x01\x0B")) {
				t.Fatalf("%s: expected the filter RISCV in the header, got none", method)
			}
			for i, props := range [][]byte{nil, {0, 0x10, 0, 0}, {2, 0, 0, 0}, {0xFE, 0xFF, 0xFF, 0xFF}, {3, 0, 0, 0}, {1}, {0, 0}} {
				t.Run(fmt.Sprintf("%s-solid-%s-%x", method, solid, props), func(t *testing.T) {
					t.Parallel()
					b := b
					if props != nil {
						b = addFilterProps(t, b, "\x01\x0B", props)
					}
					arc := filepath.Join(t.TempDir(), "a.7z")
					if err := os.WriteFile(arc, b, 0o644); err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					want, _ := sevenZipTree(t, arc)
					if i >= 4 {
						// 7z rejects these properties, and writes no file.
						if len(want) != 0 {
							t.Errorf("expected no file of 7z, got: %q", want)
						}
						for e, err := range walk.WalkBytes(context.Background(), b, walk.WithFormats("7zip")) {
							if err != nil {
								t.Fatalf("expected no error, got: %v", err)
							}
							for _, err := range e.Members(context.Background()) {
								if !errors.Is(err, walk.ErrNotExtracted) {
									t.Errorf("expected ErrNotExtracted, got: %v", err)
								}
							}
						}
						return
					}
					if got := walkOne(t, b, "7zip", 0x777); len(got) != 4 || !slices.Equal(got, want) {
						t.Errorf("expected 4 files %q,\n got: %q", want, got)
					}
				})
			}
		}
	}
}

// addFilterProps adds properties to each coder of the header of the archive
// b that has none and whose flag and identifier are coder. The header is not
// compressed.
func addFilterProps(t *testing.T, b []byte, coder string, props []byte) []byte {
	t.Helper()
	with := append([]byte{coder[0] | 0x20}, coder[1:]...)
	with = append(append(with, byte(len(props))), props...)
	return editSevenZip(t, b, []byte(coder), with)
}

// editSevenZip replaces old with with in the header of the archive b, which
// must hold it and is not compressed, and writes its checksums again.
func editSevenZip(t *testing.T, b, old, with []byte) []byte {
	t.Helper()
	const headerSize = 32
	le := binary.LittleEndian
	next := headerSize + int(le.Uint64(b[12:]))
	h := bytes.ReplaceAll(b[next:], old, with)
	if !bytes.Contains(b[next:], old) {
		t.Fatalf("expected %x in the header, got: %x", old, b[next:])
	}
	out := append(slices.Clone(b[:next]), h...)
	le.PutUint64(out[20:], uint64(len(h)))
	le.PutUint32(out[28:], crc32.ChecksumIEEE(h))
	le.PutUint32(out[8:], crc32.ChecksumIEEE(out[12:headerSize]))
	return out
}

// TestWalkSevenZipAESProps encrypts an archive again with other properties of
// 7zAES than 7z writes: other counts of rounds, a salt, and other sizes of the
// IV. The walker gives the files that binwalk-ng gives. It skips without 7z.
func TestWalkSevenZipAESProps(t *testing.T) {
	t.Parallel()
	bw := oracle.OpenBinwalk(t)
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	src := t.TempDir()
	content := bytes.Repeat([]byte("0123456789abcdef"), 5)
	if err := os.WriteFile(filepath.Join(src, "a.txt"), content, 0o644); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	b := sevenZipAdd(t, src, "-m0=Copy", "-mhc=off", "-p''")
	at := bytes.Index(b, []byte("\x24\x06\xF1\x07\x01"))
	if at < 0 {
		t.Fatal("expected the coder 7zAES in the header, got none")
	}
	old := b[at : at+6+int(b[at+5])]
	const some = "0123456789abcdefg"
	for _, test := range []struct {
		power    byte
		salt, iv string
		files    bool
	}{
		{0, "", "", true},
		{1, "", some[:16], true},
		{10, some[:1], some[:16], true},
		{10, some[:16], some[:1], true},
		{16, some[:7], "", true},
		{19, "", some[:8], true},
		{24, some[:3], some[:16], true},
		{25, "", some[:16], false},
		{62, "", some[:16], false},
		{63, "", some[:16], true},
		{63, some[:16], some[:16], true},
	} {
		t.Run(fmt.Sprintf("%d-%d-%d", test.power, len(test.salt), len(test.iv)), func(t *testing.T) {
			t.Parallel()
			coder := []byte{0x24, 0x06, 0xF1, 0x07, 0x01, 0, test.power}
			if test.salt+test.iv != "" {
				var sizes byte
				if n := len(test.salt); n > 0 {
					coder[6] |= 0x80
					sizes = byte(n-1) << 4
				}
				if n := len(test.iv); n > 0 {
					coder[6] |= 0x40
					sizes |= byte(n - 1)
				}
				coder = append(coder, sizes)
				coder = append(coder, test.salt+test.iv...)
			}
			coder[5] = byte(len(coder) - 6)
			arc := editSevenZip(t, b, old, coder)
			var iv [aes.BlockSize]byte
			copy(iv[:], test.iv)
			block, err := aes.NewCipher(sevenZipKey(test.power, test.salt))
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(arc[32:32+len(content)], content)
			if msg := extractCompare(bw, t.TempDir(), 0, corpus.Input{Name: t.Name(), Data: arc}, []string{"7zip"}); msg != "" {
				t.Error(msg)
			}
			if test.files {
				exp := []string{fileLine("a.txt", content, false) + " false"}
				if got := walkOne(t, arc, "7zip", 0x99); !slices.Equal(got, exp) {
					t.Errorf("expected %q, got: %q", exp, got)
				}
			}
		})
	}
}

// sevenZipKey is the key of 7zAES for the password of two apostrophes, with
// one hash for each round.
func sevenZipKey(power byte, salt string) []byte {
	const password = "'\x00'\x00"
	if power == 63 {
		return append([]byte(salt+password), make([]byte, 32)...)[:32]
	}
	h := sha256.New()
	if power > 24 {
		return h.Sum(nil) // 7z rejects it
	}
	for i := range uint64(1) << power {
		h.Write([]byte(salt + password))
		h.Write(binary.LittleEndian.AppendUint64(nil, i))
	}
	return h.Sum(nil)
}

// riscvCode makes 256 KiB of instructions of RISC-V that the filter changes,
// and others that look like them: JAL and AUIPC of each register, with a
// second instruction that uses the same register or another one.
func riscvCode() []byte {
	rng := rand.New(rand.NewPCG(9, 10))
	le := binary.LittleEndian
	b := make([]byte, 0, 256<<10+16)
	for len(b) < 256<<10 {
		r := rng.Uint32()
		rd := rng.Uint32() % 32
		if rng.IntN(3) == 0 {
			rd = []uint32{0, 1, 2, 5}[rng.IntN(4)]
		}
		switch rng.IntN(6) {
		case 0:
			b = le.AppendUint32(b, r&0xFFFFF000|rd<<7|0x6F)
		case 1:
			b = le.AppendUint32(b, r&0xFFFFF000|rd<<7|0x17)
			b = le.AppendUint32(b, rng.Uint32()&^(0x1F<<15)|rd<<15|3)
		case 2:
			b = le.AppendUint32(b, r&0xFFFFF000|rd<<7|0x17)
			b = le.AppendUint32(b, rng.Uint32())
		case 3:
			// The form that the encoder makes, which it must keep apart.
			b = le.AppendUint32(b, r&0xFFFFF000|0x3117)
			b = le.AppendUint32(b, rng.Uint32())
		case 4:
			b = le.AppendUint16(b, uint16(r))
		default:
			b = le.AppendUint32(b, r)
		}
	}
	return b
}
