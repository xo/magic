package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return b
}

func pattern(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func TestClampPassword(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		password string
		exp      int
	}{
		{"empty", "", 0},
		{"short", "hunter2", 7},
		{"exact", strings.Repeat("A", 127), 127},
		{"one more", strings.Repeat("A", 128), 127},
		{"code points", strings.Repeat("\U0001f600", 140), 127 * 4},
		{"exact code points", strings.Repeat("é", 127), 254},
		{"not UTF-8", strings.Repeat("\xe9", 200), 127},
		{"cut UTF-8", strings.Repeat("é", 100) + "\xc3", 127},
	}
	for _, tt := range tests {
		if got := ClampPassword([]byte(tt.password)); string(got) != tt.password[:tt.exp] {
			t.Errorf("%s: expected %d bytes, got: %d", tt.name, tt.exp, len(got))
		}
	}
}

// ciphers holds what rars gives for each cipher.
var ciphers = []struct {
	name   string
	open   func(testing.TB) StreamCipher
	plain  string
	cipher string
}{
	{
		"rar13", func(testing.TB) StreamCipher { return NewRAR13([]byte("password")) },
		"hello world", "37cdaabd104e6f6eb530e6",
	},
	{
		"rar15", func(testing.TB) StreamCipher { return NewRAR15([]byte("password")) },
		"hello world", "2bb9f39c41a6aae71a7a7b",
	},
	{
		"rar15 with a zero", func(testing.TB) StreamCipher { return NewRAR15([]byte("password\x00ignored")) },
		"hello world", "2bb9f39c41a6aae71a7a7b",
	},
	{
		"rar20", func(testing.TB) StreamCipher { return NewRAR20([]byte("password")) },
		"0123456789abcdefRAR2.0 block pad",
		"b714545a558bcaf7bc1838171d9e31ab814072fe027676654aa53f4bb30cad07",
	},
	{
		"rar20 longest password", func(testing.TB) StreamCipher {
			return NewRAR20([]byte(strings.Repeat("\U0001f600", 127) + "ignored"))
		},
		"0123456789abcdef", "a2a3fcc5c6f9782365520c8fac4a21d8",
	},
	{
		"rar30", func(t testing.TB) StreamCipher {
			return rar30(t, "password", &[8]byte{1, 2, 3, 4, 5, 6, 7, 8})
		},
		"0123456789abcdefRAR AES CBC data",
		"5e59cea116caa21d4dc505eba93f7bcd0d04ffea60673daf6a8f02b203c87dde",
	},
	{
		"rar30 long password", func(t testing.TB) StreamCipher {
			salt := [8]byte([]byte("longsalt"))
			return rar30(t, "this-password-is-deliberately-long-enough-to-exceed-64-bytes-utf16", &salt)
		},
		"0123456789abcdefRAR AES CBC data",
		"b9a7ac4b810a5cf16ed45a4cbc1e2eef537b89637ac57a1efc433c18eafd54ed",
	},
	{
		"rar50", func(t testing.TB) StreamCipher {
			// NIST SP 800-38A F.2.5.
			key := [32]byte(unhex(t, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"))
			iv := [16]byte(unhex(t, "000102030405060708090a0b0c0d0e0f"))
			return NewRAR50(&key, &iv)
		},
		"\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a" +
			"\xae\x2d\x8a\x57\x1e\x03\xac\x9c\x9e\xb7\x6f\xac\x45\xaf\x8e\x51",
		"f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
	},
}

func rar30(t testing.TB, password string, salt *[8]byte) *RAR30 {
	t.Helper()
	c, err := NewRAR30([]byte(password), salt)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	return c
}

func TestCiphers(t *testing.T) {
	t.Parallel()
	for _, tt := range ciphers {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := []byte(tt.plain)
			if err := tt.open(t).Encrypt(data); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if got := hex.EncodeToString(data); got != tt.cipher {
				t.Errorf("expected %s, got: %s", tt.cipher, got)
			}
			if err := tt.open(t).Decrypt(data); err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if string(data) != tt.plain {
				t.Errorf("expected %q, got: %q", tt.plain, data)
			}
		})
	}
}

func TestStreams(t *testing.T) {
	t.Parallel()
	for _, tt := range ciphers {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			start := tt.open(t)
			// A derivation is slow, so RAR 3 clones its first cipher.
			open := func() StreamCipher {
				if c, ok := start.(*RAR30); ok {
					return c.Clone()
				}
				return tt.open(t)
			}
			for _, size := range []int{0, 1, 15, 16, 17, 4096, window - 1, window, window + 1, 200001} {
				plain := pattern(size)
				padded := size
				if start.blockLen() > 1 {
					padded = (size + BlockSize - 1) / BlockSize * BlockSize
				}
				want := make([]byte, padded)
				copy(want, plain)
				if err := open().Encrypt(want); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}

				var packed bytes.Buffer
				w := NewWriter(&packed, open())
				for rest := plain; len(rest) > 0; {
					n, err := w.Write(rest[:min(len(rest), 1+size/3)])
					if err != nil {
						t.Fatalf("expected no error, got: %v", err)
					}
					rest = rest[n:]
				}
				if err := w.Close(); err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if !bytes.Equal(packed.Bytes(), want) || w.Written() != int64(padded) {
					t.Fatalf("size %d: expected the bytes of Encrypt, got others", size)
				}
				if _, err := w.Write([]byte{1}); err == nil {
					t.Errorf("expected an error after Close, got: nil")
				}

				for _, wrap := range []func(io.Reader) io.Reader{
					func(r io.Reader) io.Reader { return r },
					iotest.HalfReader, iotest.DataErrReader,
				} {
					got, err := io.ReadAll(NewReader(wrap(bytes.NewReader(want)), open()))
					if err != nil {
						t.Fatalf("size %d: expected no error, got: %v", size, err)
					}
					if len(got) != padded || !bytes.Equal(got[:size], plain) {
						t.Fatalf("size %d: expected the plain bytes, got others", size)
					}
				}
			}
		})
	}
}

func TestCutBlock(t *testing.T) {
	t.Parallel()
	for _, tt := range ciphers {
		c := tt.open(t)
		if c.blockLen() == 1 {
			continue
		}
		data := pattern(100)
		if err := c.Encrypt(data); !errors.Is(err, ErrUnaligned) {
			t.Errorf("%s: expected %v, got: %v", tt.name, ErrUnaligned, err)
		}
		if err := c.Decrypt(data); !errors.Is(err, ErrUnaligned) {
			t.Errorf("%s: expected %v, got: %v", tt.name, ErrUnaligned, err)
		}
		r := NewReader(iotest.OneByteReader(bytes.NewReader(data)), c)
		got, err := io.ReadAll(r)
		if len(got) != 96 {
			t.Errorf("%s: expected 96 bytes, got: %d", tt.name, len(got))
		}
		if want := c.cutBlock(); !errors.Is(err, want) {
			t.Errorf("%s: expected %v, got: %v", tt.name, want, err)
		}
		if _, isRAR50 := c.(*RAR50); errors.Is(err, io.ErrUnexpectedEOF) != isRAR50 {
			t.Errorf("%s: expected an unexpected end only for RAR 5, got: %v", tt.name, err)
		}
		if _, err := r.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
			t.Errorf("%s: expected the same error again, got: %v", tt.name, err)
		}
	}
}

func TestReaderErrors(t *testing.T) {
	t.Parallel()
	var key [32]byte
	var iv [16]byte
	r := NewReader(iotest.TimeoutReader(bytes.NewReader(make([]byte, window*2))), NewRAR50(&key, &iv))
	if got, err := io.ReadAll(r); !errors.Is(err, iotest.ErrTimeout) || len(got) != window {
		t.Errorf("expected %v after %d bytes, got: %v after %d", iotest.ErrTimeout, window, err, len(got))
	}
	r.Reset(bytes.NewReader(make([]byte, 32)), NewRAR50(&key, &iv))
	if got, err := io.ReadAll(r); err != nil || len(got) != 32 {
		t.Errorf("expected 32 bytes, got: %d and %v", len(got), err)
	}
	r.Reset(empty{}, NewRAR50(&key, &iv))
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, io.ErrNoProgress) {
		t.Errorf("expected %v, got: %v", io.ErrNoProgress, err)
	}
	w := NewWriter(short{}, NewRAR50(&key, &iv))
	_, _ = w.Write(make([]byte, 20))
	if err := w.Close(); !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("expected %v, got: %v", io.ErrShortWrite, err)
	}
}

type empty struct{}

func (empty) Read([]byte) (int, error) { return 0, nil }

type short struct{}

func (short) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestRAR13Comment(t *testing.T) {
	t.Parallel()
	data := []byte("a comment")
	_ = NewRAR13Comment().Encrypt(data)
	if exp, got := "b515468d13e8027a3c", hex.EncodeToString(data); got != exp {
		t.Errorf("expected %s, got: %s", exp, got)
	}
}

func TestDeriveRAR30(t *testing.T) {
	t.Parallel()
	salted := func(s string) *[8]byte { return (*[8]byte)([]byte(s)) }
	tests := []struct {
		password string
		salt     *[8]byte
		key, iv  string
	}{
		{"", nil, "1ca3e7bf37bd395fb33d3391344b4466", "7daa41ef28e12af520dc5b9e0e3317e5"},
		{"password", salted("rarsalt!"), "8323269120f76fcb2995bddf24c3bb4a", "ef872fb1e2ef917d2024528e6d385ebf"},
		// Both sides of the length where RAR 3 changes the password.
		{"abcdefghijklmnopqrstuvwxyz01234", nil, "de5b6bfb0ddf080e164e3947bf6bb692", "f6d2144c96e0fcd4b713e343d6e86c73"},
		{"abcdefghijklmnopqrstuvwxyz012345", nil, "036f38caeb0107c1906ce24cf8b53cc3", "8e7ba4b5e2e515387415a6c02a876a82"},
		{strings.Repeat("\U0001f642", 128), salted("longsalt"), "73b0c01f35ff15cad9aebf9fcaa66ea8", "44d94e6ca0fefe85c9fae74f194143c0"},
	}
	for _, tt := range tests {
		key, iv, err := DeriveRAR30([]byte(tt.password), tt.salt)
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got := hex.EncodeToString(key[:]); got != tt.key {
			t.Errorf("%q: expected key %s, got: %s", tt.password, tt.key, got)
		}
		if got := hex.EncodeToString(iv[:]); got != tt.iv {
			t.Errorf("%q: expected IV %s, got: %s", tt.password, tt.iv, got)
		}
	}
	if _, err := NewRAR30([]byte("\xffpassword"), nil); !errors.Is(err, ErrPasswordEncoding) {
		t.Errorf("expected %v, got: %v", ErrPasswordEncoding, err)
	}
}

func TestDeriveRAR50(t *testing.T) {
	t.Parallel()
	salt := [16]byte(unhex(t, "00010203101112132021222330313233"))
	k, err := DeriveRAR50([]byte("password"), &salt, 4)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	record := k.CheckRecord()
	for _, tt := range []struct {
		name, exp string
		got       []byte
	}{
		{"key", "cae43ebc57fcbdfc97ddc6f4a2d09687fd06010b51f651bec8f911f20caf008f", k.Key[:]},
		{"hash key", "e65c566ff17139eaabdf60986e64058aac7e8dd82d6c5b027dd2e6d761a44d3c", k.HashKey[:]},
		{"check", "118929fdcad8a74f", k.Check[:]},
		{"record", "118929fdcad8a74f5379ff2d", record[:]},
	} {
		if got := hex.EncodeToString(tt.got); got != tt.exp {
			t.Errorf("%s: expected %s, got: %s", tt.name, tt.exp, got)
		}
	}
	if exp, got := uint32(0xd742398d), k.MACCRC32(0x12345678); got != exp {
		t.Errorf("expected %#x, got: %#x", exp, got)
	}
	if _, err := DeriveRAR50(nil, &salt, MaxKDFCount+1); !errors.Is(err, ErrKDFCount) {
		t.Errorf("expected %v, got: %v", ErrKDFCount, err)
	}
}

func TestCheckPassword(t *testing.T) {
	t.Parallel()
	k, err := DeriveRAR50([]byte("secret"), new([16]byte), 0)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	record := k.CheckRecord()
	if err := k.CheckPassword(&record); err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
	for i := range record {
		bad := record
		bad[i] ^= 1
		if err := k.CheckPassword(&bad); !errors.Is(err, ErrPassword) {
			t.Errorf("byte %d: expected %v, got: %v", i, ErrPassword, err)
		}
	}
	// WinRAR 5.21 wrote zeros, whatever the password.
	if err := k.CheckPassword(&[12]byte{8: 1}); err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
}

func TestKeyCache(t *testing.T) {
	t.Parallel()
	var cache KeyCache
	salt := [8]byte{1}
	a, err := cache.RAR30([]byte("p"), &salt)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	data := make([]byte, 16)
	_ = a.Encrypt(data)
	b, _ := cache.RAR30([]byte("p"), &salt)
	if err := b.Decrypt(data); err != nil || !bytes.Equal(data, make([]byte, 16)) {
		t.Errorf("expected a cipher at its start, got another")
	}
	if a.block != b.block {
		t.Errorf("expected one derivation, got two")
	}
	if c, _ := cache.RAR30([]byte("p"), nil); c.block == b.block {
		t.Errorf("expected another key without the salt, got the same")
	}
	if _, err := cache.RAR30([]byte("\xff"), nil); !errors.Is(err, ErrPasswordEncoding) {
		t.Errorf("expected %v, got: %v", ErrPasswordEncoding, err)
	}

	k1, _ := cache.RAR50([]byte("p"), new([16]byte), 1)
	k2, _ := cache.RAR50([]byte("p"), new([16]byte), 1)
	k3, _ := cache.RAR50([]byte("p"), new([16]byte), 2)
	if k1 != k2 || k1 == k3 {
		t.Errorf("expected one derivation for each count, got another number")
	}
	if _, err := cache.RAR50(nil, new([16]byte), 25); !errors.Is(err, ErrKDFCount) {
		t.Errorf("expected %v, got: %v", ErrKDFCount, err)
	}
}

func TestNewLegacy(t *testing.T) {
	t.Parallel()
	for version, exp := range map[byte]StreamCipher{
		15: &RAR15{}, 20: &RAR20{}, 26: &RAR20{}, 29: &RAR30{}, 36: &RAR30{}, 13: nil, 21: nil,
	} {
		c, err := NewLegacy(version, []byte("p"), nil, nil)
		if (err != nil) != (exp == nil) || (exp == nil && !errors.Is(err, ErrVersion)) {
			t.Errorf("version %d: got: %v", version, err)
			continue
		}
		if exp != nil && c.blockLen() != exp.blockLen() {
			t.Errorf("version %d: expected blocks of %d, got: %d", version, exp.blockLen(), c.blockLen())
		}
	}
	if _, err := NewLegacy(29, []byte("\xff"), nil, new(KeyCache)); !errors.Is(err, ErrPasswordEncoding) {
		t.Errorf("expected %v, got: %v", ErrPasswordEncoding, err)
	}
}

func BenchmarkDeriveRAR30(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = DeriveRAR30([]byte("password"), &[8]byte{1})
	}
}

func BenchmarkDeriveRAR50(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_, _ = DeriveRAR50([]byte("password"), &[16]byte{1}, WriteKDFCount)
	}
}

func BenchmarkCiphers(b *testing.B) {
	for _, tt := range ciphers {
		b.Run(tt.name, func(b *testing.B) {
			c := tt.open(b)
			data := make([]byte, 1<<16)
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				_ = c.Decrypt(data)
			}
		})
	}
}
