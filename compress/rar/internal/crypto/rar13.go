// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/crypto/rar13.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package crypto

import "math/bits"

// RAR13 is the cipher of RAR 1.3 and 1.4: a sum of three key bytes. The
// archive comments of these versions use it with a fixed key.
type RAR13 struct {
	key [3]byte
}

// NewRAR13 makes the cipher of a password.
func NewRAR13(password []byte) *RAR13 {
	c := new(RAR13)
	for _, b := range ClampPassword(password) {
		c.key[0] += b
		c.key[1] ^= b
		c.key[2] = bits.RotateLeft8(c.key[2]+b, 1)
	}
	return c
}

// NewRAR13Comment makes the cipher of an archive comment.
func NewRAR13Comment() *RAR13 {
	return &RAR13{key: [3]byte{0, 7, 77}}
}

// Encrypt encrypts data in place. It never fails.
func (c *RAR13) Encrypt(data []byte) error {
	k0, k1, k2 := c.key[0], c.key[1], c.key[2]
	for i := range data {
		k1 += k2
		k0 += k1
		data[i] += k0
	}
	c.key[0], c.key[1] = k0, k1
	return nil
}

// Decrypt decrypts data in place. It never fails.
func (c *RAR13) Decrypt(data []byte) error {
	k0, k1, k2 := c.key[0], c.key[1], c.key[2]
	for i := range data {
		k1 += k2
		k0 += k1
		data[i] -= k0
	}
	c.key[0], c.key[1] = k0, k1
	return nil
}

func (c *RAR13) blockLen() int   { return 1 }
func (c *RAR13) cutBlock() error { return errCut }
