// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates the CBC mode of src/crypto/mod.rs of the crate rars, at
// the commit that docs/upstream/upstreams.tsv names (D74).

package crypto

import "crypto/cipher"

// cbc is a block cipher in CBC mode that goes on from call to call.
type cbc struct {
	block cipher.Block
	iv    [BlockSize]byte

	// One of them is set once the cipher worked in that direction.
	encrypter, decrypter cipher.BlockMode
}

// IV gives the block that the next call chains from.
func (c *cbc) IV() [BlockSize]byte { return c.iv }

// Encrypt encrypts whole blocks in place.
func (c *cbc) Encrypt(data []byte) error {
	if len(data)%BlockSize != 0 {
		return ErrUnaligned
	}
	if len(data) == 0 {
		return nil
	}
	if c.encrypter == nil {
		c.encrypter = cipher.NewCBCEncrypter(c.block, c.iv[:])
		c.decrypter = nil
	}
	c.encrypter.CryptBlocks(data, data)
	copy(c.iv[:], data[len(data)-BlockSize:])
	return nil
}

// Decrypt decrypts whole blocks in place.
func (c *cbc) Decrypt(data []byte) error {
	if len(data)%BlockSize != 0 {
		return ErrUnaligned
	}
	if len(data) == 0 {
		return nil
	}
	if c.decrypter == nil {
		c.decrypter = cipher.NewCBCDecrypter(c.block, c.iv[:])
		c.encrypter = nil
	}
	copy(c.iv[:], data[len(data)-BlockSize:])
	c.decrypter.CryptBlocks(data, data)
	return nil
}

func (c *cbc) blockLen() int { return BlockSize }
