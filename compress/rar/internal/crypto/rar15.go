// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/crypto/rar15.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package crypto

import (
	"bytes"
	"hash/crc32"
	"math/bits"
)

// RAR15 is the cipher of RAR 1.5: a stream of bytes from four words of state.
type RAR15 struct {
	key [4]uint16
}

// NewRAR15 makes the cipher of a password. The password ends at its first zero
// byte, because RAR 1.5 takes it as a C string.
func NewRAR15(password []byte) *RAR15 {
	password = ClampPassword(password)
	if i := bytes.IndexByte(password, 0); i >= 0 {
		password = password[:i]
	}
	crc := ^crc32.ChecksumIEEE(password)
	c := &RAR15{key: [4]uint16{uint16(crc), uint16(crc >> 16)}}
	for _, b := range password {
		entry := crc32.IEEETable[b]
		c.key[2] ^= uint16(b) ^ uint16(entry)
		c.key[3] += uint16(b) + uint16(entry>>16)
	}
	return c
}

// Encrypt encrypts data in place. It never fails.
func (c *RAR15) Encrypt(data []byte) error {
	k0, k1, k2, k3 := c.key[0], c.key[1], c.key[2], c.key[3]
	for i := range data {
		k0 += 0x1234
		entry := crc32.IEEETable[byte(k0>>1)]
		k1 ^= uint16(entry)
		k2 -= uint16(entry >> 16)
		k0 ^= k2
		k3 = bits.RotateLeft16(k3, -1) ^ k1
		k3 = bits.RotateLeft16(k3, -1)
		k0 ^= k3
		data[i] ^= byte(k0 >> 8)
	}
	c.key = [4]uint16{k0, k1, k2, k3}
	return nil
}

// Decrypt decrypts data in place, which is the same as Encrypt.
func (c *RAR15) Decrypt(data []byte) error { return c.Encrypt(data) }

func (c *RAR15) blockLen() int   { return 1 }
func (c *RAR15) cutBlock() error { return errCut }
