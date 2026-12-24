// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/crypto/rar50.rs and its implementation.rs of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package crypto

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// MaxKDFCount is the largest count that a RAR 5 archive can ask for. The
	// count is a power of two, so this is 16777216 rounds.
	MaxKDFCount = 24
	// WriteKDFCount is the count of new archives, as WinRAR writes it.
	WriteKDFCount = 15
)

// errCut50 reports a RAR 5 member that ends inside a cipher block.
var errCut50 = fmt.Errorf("truncated RAR 5 encrypted stream: %w", io.ErrUnexpectedEOF)

// Keys50 is what a RAR 5 archive takes from a password.
type Keys50 struct {
	// Key encrypts the data.
	Key [32]byte
	// HashKey makes the MACs of the checksums.
	HashKey [32]byte
	// Check tells a wrong password.
	Check [8]byte
}

// DeriveRAR50 derives the keys of a password. It is PBKDF2 with HMAC-SHA256,
// which gives the key after 2^count rounds, the hash key 16 rounds later and
// the check 16 rounds after that.
func DeriveRAR50(password []byte, salt *[16]byte, count byte) (*Keys50, error) {
	if count > MaxKDFCount {
		return nil, ErrKDFCount
	}
	prf := hmac.New(sha256.New, ClampPassword(password))
	// The buffers are one allocation, and the rounds make none.
	buf := new(struct{ u, sum [sha256.Size]byte })
	_, _ = prf.Write(salt[:])
	_, _ = prf.Write([]byte{0, 0, 0, 1})
	prf.Sum(buf.u[:0])
	buf.sum = buf.u

	var taps [3][sha256.Size]byte
	rounds := 1<<count - 1
	for i := range taps {
		for range rounds {
			prf.Reset()
			_, _ = prf.Write(buf.u[:])
			prf.Sum(buf.u[:0])
			subtle.XORBytes(buf.sum[:], buf.sum[:], buf.u[:])
		}
		taps[i] = buf.sum
		rounds = 16
	}
	k := &Keys50{Key: taps[0], HashKey: taps[1]}
	for i, b := range taps[2] {
		k.Check[i%8] ^= b
	}
	return k, nil
}

// CheckPassword compares the keys with the check record of an archive. It
// gives ErrPassword if they do not match, or if the record is damaged.
//
// A check of eight zero bytes proves nothing, because WinRAR 5.21 and older
// wrote it for every password. It gives no error, and the checksum of the data
// decides.
func (k *Keys50) CheckPassword(record *[12]byte) error {
	check := (*[8]byte)(record[:])
	if *check == [8]byte{} {
		return nil
	}
	sum := sha256.Sum256(check[:])
	if subtle.ConstantTimeCompare(sum[:4], record[8:])&subtle.ConstantTimeCompare(k.Check[:], check[:]) != 1 {
		return ErrPassword
	}
	return nil
}

// CheckRecord gives the check record that an archive stores: the check and
// four bytes of its SHA-256.
func (k *Keys50) CheckRecord() [12]byte {
	var record [12]byte
	copy(record[:], k.Check[:])
	sum := sha256.Sum256(k.Check[:])
	copy(record[8:], sum[:])
	return record
}

// MACCRC32 gives the value that an encrypted member stores for its CRC32.
func (k *Keys50) MACCRC32(crc uint32) uint32 {
	var value [4]byte
	binary.LittleEndian.PutUint32(value[:], crc)
	sum := k.mac(value[:])
	crc = 0
	for i := 0; i < len(sum); i += 4 {
		crc ^= binary.LittleEndian.Uint32(sum[i:])
	}
	return crc
}

// MACHash gives the value that an encrypted member stores for its BLAKE2sp.
func (k *Keys50) MACHash(hash [32]byte) [32]byte {
	return k.mac(hash[:])
}

func (k *Keys50) mac(data []byte) (sum [sha256.Size]byte) {
	h := hmac.New(sha256.New, k.HashKey[:])
	_, _ = h.Write(data)
	h.Sum(sum[:0])
	return sum
}

// RAR50 is the cipher of RAR 5: AES-256 in CBC mode.
type RAR50 struct {
	cbc
}

// NewRAR50 makes the cipher of a key and an IV.
func NewRAR50(key *[32]byte, iv *[16]byte) *RAR50 {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		// A key of 32 bytes is always good.
		panic(err)
	}
	return &RAR50{cbc: cbc{block: block, iv: *iv}}
}

func (c *RAR50) cutBlock() error { return errCut50 }
