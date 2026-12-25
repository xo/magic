//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package encrypted

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/xo/magic/walk"
)

// seal encrypts data with AES in CBC mode. The data must be whole blocks.
func seal(tb testing.TB, data, key, iv []byte) []byte {
	tb.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		tb.Fatalf("expected no error, got: %v", err)
	}
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	return out
}

// pad adds the padding of PKCS#7.
func pad(b []byte) []byte {
	n := aes.BlockSize - len(b)%aes.BlockSize
	return append(b[:len(b):len(b)], bytes.Repeat([]byte{byte(n)}, n)...)
}

// seamaImage is a SEAMA header with only the signature sign, as an image of
// D-Link starts, and then data, up to a whole block.
func seamaImage(sign string, data []byte) []byte {
	meta := "signature=" + sign + "\x00"
	meta += string(make([]byte, -len(meta)&3))
	b := []byte("\x5E\xA3\xA4\x17\x00\x00")
	b = binary.BigEndian.AppendUint16(b, uint16(len(meta)))
	b = append(b, 0, 0, 0, 0)
	b = append(append(b, meta...), data...)
	return append(b, make([]byte, -len(b)&15)...)
}

// encimg encrypts data as the program encimg of D-Link, with the keys of the
// board that encimgBoards names.
func encimg(tb testing.TB, data []byte, sign string, board int) []byte {
	tb.Helper()
	b := []byte(encimgBoards[board])
	return seal(tb, data, encimgXOR([]byte(sign), b[0x20:0x40]), encimgXOR([]byte(sign), b[0x60:0x70]))
}

// dkbsImage is the header of 0xA0 bytes of a DKBS image, with a board ID that
// has the magic at its offset 7, and with the size of the
// data that follows it.
func dkbsImage(board string, data []byte) []byte {
	h := make([]byte, 0xA0, 0xA0+len(data))
	copy(h, board)
	copy(h[0x28:], "v1.00b01")
	binary.BigEndian.PutUint32(h[0x68:], uint32(len(data)))
	copy(h[0x70:], "/dev/mtdblock/2")
	return append(h, data...)
}

// r95 encrypts data with a password, as openssl enc does, with 512 bytes
// before it, which start with the header of DKBS.
func r95(tb testing.TB, data []byte, password string) []byte {
	tb.Helper()
	enc := []byte("Salted__saltsalt")
	key, iv, ok := openSSLKeyIV(enc, password, sha256.New, nil)
	if !ok {
		tb.Fatal("expected a key, got none")
	}
	enc = append(enc, seal(tb, pad(data), key, iv)...)
	b := dkbsImage("DIR-000_dkbs_R95", make([]byte, 512-0xA0))
	binary.BigEndian.PutUint32(b[0x68:], uint32(len(enc)))
	return append(b, enc...)
}

// dlk encrypts data as the firmware of the format DLK: a JBOOT header with a
// signature, and one with the data, in blocks that each start with their IV.
func dlk(tb testing.TB, data []byte, rom, key string, blockSize int) []byte {
	tb.Helper()
	var enc []byte
	for i := 0; len(data) > 0; i++ {
		n := min(blockSize, len(data))
		iv := sha256.Sum256([]byte{byte(i)})
		enc = append(append(enc, iv[:16]...), seal(tb, pad(data[:n]), []byte(key), iv[:16])...)
		data = data[n:]
	}
	header := func(block, size int) []byte {
		h := make([]byte, 0x50)
		copy(h, rom)
		binary.LittleEndian.PutUint32(h[0x10:], uint32(block))
		h[0x1A] = 1 // lpvs
		binary.LittleEndian.PutUint32(h[0x2C:], uint32(size))
		copy(h[0x40:], "BH\x02\x00")
		return h
	}
	b := append(header(0, 64), bytes.Repeat([]byte{0x5A}, 64)...)
	return append(append(b, header(blockSize, len(enc))...), enc...)
}

// TestDecrypt encrypts data with the keys that the package carries, and
// expects the walker to find each image and to decrypt it.
func TestDecrypt(t *testing.T) {
	t.Parallel()
	text := bytes.Repeat([]byte("a line of the firmware\n"), 40)
	type image struct {
		name, format string
		data, exp    []byte
	}
	images := make([]image, 0, 5+len(encimgBoards)+1+len(mh01Keys))
	// The board of encimg gives the first bytes of the image, because each
	// image starts with the same header. They are the magic of encfw.
	for _, i := range []struct {
		sign  string
		board int
	}{
		{"wapac25_dlink.2015_dap1665", 0},
		{"wrgac43s_dlink.2015_dir822c1", 4},
		{"wrgac65_dlink.2015_dir842", 5},
		{"wrgac05_dlob.hans_dir850l", 1},
		{"wrgac25_dlink.2013gui_dir850l", 2},
	} {
		exp := seamaImage(i.sign, text)
		images = append(images, image{i.sign, "encfw", encimg(t, exp, i.sign, i.board), exp})
	}
	// The key of this image comes from the board ID at its start.
	for i := range encimgBoards {
		const board = "DIR-000_dkbs_A1"
		exp := seamaImage(board, text)
		images = append(images, image{fmt.Sprintf("%s %d", board, i), "dkbs", dkbsImage(board, encimg(t, exp, board, i)), exp})
	}
	dtb := append([]byte("\xd0\x0d\xfe\xed"), text...)
	images = append(images, image{"R95", "dkbs", r95(t, dtb, "A11E331C15CE73ABA8E06171A11D2FB6"), dtb})
	for i, k := range mh01Keys {
		rom := []string{"DLK6E8202001", "DLK6E6110002"}[i%2]
		images = append(images, image{"DLK " + k.name, "dlke", dlk(t, text, rom, k.key, 256), text})
	}
	for _, i := range images {
		t.Run(i.name, func(t *testing.T) {
			t.Parallel()
			if got := decryptOne(t, i.data, i.format); !bytes.Equal(got, i.exp) {
				t.Errorf("expected %d bytes, got: %d: %.40q", len(i.exp), len(got), got)
			}
		})
	}
}

// decryptOne walks data, which holds one match of format, and returns its
// decrypted.bin.
func decryptOne(t *testing.T, data []byte, format string) []byte {
	t.Helper()
	var out []byte
	n := 0
	for e, err := range walk.WalkBytes(context.Background(), data, walk.WithFormats(format)) {
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		for m, err := range e.Members(context.Background()) {
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if m.Name != "decrypted.bin" {
				t.Errorf("expected decrypted.bin, got: %s", m.Name)
			}
			r, err := m.Open()
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if out, err = io.ReadAll(r); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected 1 file, got: %d", n)
	}
	return out
}

// TestDecryptSamples decrypts the samples of the corpus. The gate of the test
// module compares them with binwalk-ng.
func TestDecryptSamples(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		format string
		n      int
		magic  string
	}{
		{"encfw", 5, "\x5E\xA3\xA4\x17"},
		{"dkbs", 2, ""},
		{"dlke", 2, "\x1f\x8b\x08"},
	} {
		for i := range tt.n {
			name := fmt.Sprintf("%s-enc-%d.bin", tt.format, i+1)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				data, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "corpus", "testdata", "walk", name))
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if got := decryptOne(t, data, tt.format); !bytes.HasPrefix(got, []byte(tt.magic)) {
					t.Errorf("expected data that starts with %q, got: %.8q", tt.magic, got)
				}
			})
		}
	}
}
