// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This package translates src/crypto of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: rars clears keys from
// memory, and this package leaves them to the garbage collector.

// Package crypto holds the ciphers and the key derivations of RAR archives,
// from RAR 1.3 to RAR 5.
//
// A password is bytes. RAR 1.3 to 2.0 use them as they are, one byte for each
// character. RAR 3 needs UTF-8, and hashes the password as UTF-16. RAR 5 hashes
// the bytes, which are UTF-8 in the archives of RARLAB.
package crypto

import (
	"errors"
	"unicode/utf8"
)

// MaxPasswordChars is the longest password that a key derivation of RAR sees.
// RARLAB copies the password into a buffer of 128 characters with a
// terminator, so nothing after character 127 counts.
const MaxPasswordChars = 127

// BlockSize is the block of every block cipher here.
const BlockSize = 16

var (
	// ErrUnaligned reports data for a block cipher that is not whole blocks.
	ErrUnaligned = errors.New("encrypted data is not block aligned")
	// ErrPasswordEncoding reports a RAR 3 password that is not UTF-8.
	ErrPasswordEncoding = errors.New("RAR 3.x password is not UTF-8")
	// ErrKDFCount reports a RAR 5 key derivation with too many rounds.
	ErrKDFCount = errors.New("RAR 5 KDF count is too large")
	// ErrPassword reports a password that does not match its check value.
	ErrPassword = errors.New("wrong password or corrupt encrypted data")
	// ErrVersion reports an unpacker version that has no known cipher.
	ErrVersion = errors.New("unsupported encryption version")
)

// ClampPassword cuts a password to MaxPasswordChars. Every key derivation here
// does it too.
//
// A character is a Unicode code point, as on Linux, where the wchar_t of
// RARLAB has four bytes. The Windows build counts UTF-16 units, so the two
// disagree on a password with characters past the first 65536 near the limit.
// A password that is not UTF-8 is single bytes, and one byte is a character.
func ClampPassword(password []byte) []byte {
	if len(password) <= MaxPasswordChars {
		return password
	}
	if !utf8.Valid(password) {
		return password[:MaxPasswordChars]
	}
	n := 0
	for i := range string(password) {
		if n == MaxPasswordChars {
			return password[:i]
		}
		n++
	}
	return password
}

// StreamCipher is a cipher that goes through the data of a member in order.
// RAR13, RAR15, RAR20, RAR30 and RAR50 implement it. NewReader and NewWriter
// drive one.
type StreamCipher interface {
	// Encrypt encrypts data in place, and goes on from the last call. A block
	// cipher gives ErrUnaligned if data is not whole blocks.
	Encrypt(data []byte) error
	// Decrypt decrypts data in place, and goes on from the last call. A block
	// cipher gives ErrUnaligned if data is not whole blocks.
	Decrypt(data []byte) error

	blockLen() int
	cutBlock() error
}

// NewLegacy gives the cipher of a RAR 1.5 to 4.x member by its unpacker
// version. The cache can be nil. The salt can be nil, and only versions from
// 29 up use it.
func NewLegacy(unpackVersion byte, password []byte, salt *[8]byte, cache *KeyCache) (StreamCipher, error) {
	switch {
	case unpackVersion == 15:
		return NewRAR15(password), nil
	case unpackVersion == 20 || unpackVersion == 26:
		return NewRAR20(password), nil
	case unpackVersion >= 29:
		c, err := cache.RAR30(password, salt)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return nil, ErrVersion
}
