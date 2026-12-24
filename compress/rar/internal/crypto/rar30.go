// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/crypto/rar30/implementation.rs of the crate rars, at
// the commit that docs/upstream/upstreams.tsv names (D74).

package crypto

import (
	"crypto/aes"
	"crypto/sha1"
	"encoding/binary"
	"math/bits"
	"unicode/utf8"
)

const (
	rar30Rounds = 0x40000
	// rar30Sample is the rounds between two bytes of the IV.
	rar30Sample = rar30Rounds / 16
)

// RAR30 is the cipher of RAR 3.x and 4.x: AES-128 in CBC mode.
type RAR30 struct {
	cbc
}

// NewRAR30 makes the cipher of a password and a salt, which can be nil. It
// hashes for some 100 ms, so callers use a KeyCache.
func NewRAR30(password []byte, salt *[8]byte) (*RAR30, error) {
	key, iv, err := DeriveRAR30(password, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err //nolint:wrapcheck // the size of the key is right
	}
	return &RAR30{cbc: cbc{block: block, iv: iv}}, nil
}

// Clone gives a cipher with the same key that goes on from the same place.
func (c *RAR30) Clone() *RAR30 {
	return &RAR30{cbc: cbc{block: c.block, iv: c.iv}}
}

func (c *RAR30) cutBlock() error { return errCut }

// DeriveRAR30 gives the key and the IV of a password and a salt, which can be
// nil.
func DeriveRAR30(password []byte, salt *[8]byte) (key, iv [16]byte, err error) {
	password = ClampPassword(password)
	if !utf8.Valid(password) {
		return key, iv, ErrPasswordEncoding
	}
	// A character has at most two UTF-16 units.
	raw := make([]byte, 0, MaxPasswordChars*4+8)
	for _, r := range string(password) {
		if r >= 0x10000 {
			r -= 0x10000
			raw = binary.LittleEndian.AppendUint16(raw, uint16(0xd800+r>>10))
			r = 0xdc00 + r&0x3ff
		}
		raw = binary.LittleEndian.AppendUint16(raw, uint16(r))
	}
	if salt != nil {
		raw = append(raw, salt[:]...)
	}
	// RAR 3 changes the password only where it fills a whole block of SHA-1.
	if len(raw) < sha1.BlockSize {
		key, iv = rar30Fast(raw)
	} else {
		key, iv = rar30Slow(raw)
	}
	return key, iv, nil
}

// rar30Fast hashes many rounds with one call, because raw never changes.
func rar30Fast(raw []byte) (key, iv [16]byte) {
	var staging [1024]byte
	record := len(raw) + 3
	whole := len(staging) / record * record
	for at := 0; at < whole; at += record {
		copy(staging[at:], raw)
	}
	h := sha1.New()
	var sum [sha1.Size]byte
	staged := 0
	for i := range rar30Rounds {
		staged += record
		staging[staged-3] = byte(i)
		staging[staged-2] = byte(i >> 8)
		staging[staged-1] = byte(i >> 16)
		sample := i%rar30Sample == 0
		if sample || staged == whole {
			_, _ = h.Write(staging[:staged])
			staged = 0
		}
		if sample {
			iv[i/rar30Sample] = h.Sum(sum[:0])[sha1.Size-1]
		}
	}
	_, _ = h.Write(staging[:staged])
	return rar30Key(h.Sum(sum[:0])), iv
}

// rar30Slow copies a fault of the SHA-1 of RAR 3. It writes the end of the
// message schedule back over its input, for each block that lies whole in the
// input after the first. So the password changes from round to round.
func rar30Slow(raw []byte) (key, iv [16]byte) {
	h := sha1.New()
	var sum [sha1.Size]byte
	var counter [3]byte
	pos := uint32(0)
	size := uint32(len(raw))
	for i := range rar30Rounds {
		_, _ = h.Write(raw)
		end := (pos + size) &^ (sha1.BlockSize - 1)
		if end > pos+sha1.BlockSize {
			for at := pos&^(sha1.BlockSize-1) + sha1.BlockSize; at != end; at += sha1.BlockSize {
				rar30Overwrite((*[sha1.BlockSize]byte)(raw[at-pos:]))
			}
		}
		counter = [3]byte{byte(i), byte(i >> 8), byte(i >> 16)}
		_, _ = h.Write(counter[:])
		pos += size + 3
		if i%rar30Sample == 0 {
			iv[i/rar30Sample] = h.Sum(sum[:0])[sha1.Size-1]
		}
	}
	return rar30Key(h.Sum(sum[:0])), iv
}

// rar30Overwrite replaces a block with the last 16 words of its schedule. It
// reads them with one byte order and writes them with the other, as RAR does.
func rar30Overwrite(block *[sha1.BlockSize]byte) {
	var w [16]uint32
	for i := range w {
		w[i] = binary.BigEndian.Uint32(block[4*i:])
	}
	for i := 16; i < 80; i++ {
		w[i&15] = bits.RotateLeft32(w[(i-3)&15]^w[(i-8)&15]^w[(i-14)&15]^w[i&15], 1)
	}
	for i, word := range w {
		binary.LittleEndian.PutUint32(block[4*i:], word)
	}
}

// rar30Key turns each word of the hash around.
func rar30Key(sum []byte) (key [16]byte) {
	for i := range key {
		key[i] = sum[i^3]
	}
	return key
}
