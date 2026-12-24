// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/crypto/rar20/implementation.rs of the crate rars, at
// the commit that docs/upstream/upstreams.tsv names (D74).

package crypto

import (
	"encoding/binary"
	"hash/crc32"
	"math/bits"
)

var rar20Key = [4]uint32{0xd3a3b879, 0x3f6d12f7, 0x7515a235, 0xa4e7f123}

var rar20Subst = [256]byte{
	215, 19, 149, 35, 73, 197, 192, 205, 249, 28, 16, 119, 48, 221, 2, 42,
	232, 1, 177, 233, 14, 88, 219, 25, 223, 195, 244, 90, 87, 239, 153, 137,
	255, 199, 147, 70, 92, 66, 246, 13, 216, 40, 62, 29, 217, 230, 86, 6,
	71, 24, 171, 196, 101, 113, 218, 123, 93, 91, 163, 178, 202, 67, 44, 235,
	107, 250, 75, 234, 49, 167, 125, 211, 83, 114, 157, 144, 32, 193, 143, 36,
	158, 124, 247, 187, 89, 214, 141, 47, 121, 228, 61, 130, 213, 194, 174, 251,
	97, 110, 54, 229, 115, 57, 152, 94, 105, 243, 212, 55, 209, 245, 63, 11,
	164, 200, 31, 156, 81, 176, 227, 21, 76, 99, 139, 188, 127, 17, 248, 51,
	207, 120, 189, 210, 8, 226, 41, 72, 183, 203, 135, 165, 166, 60, 98, 7,
	122, 38, 155, 170, 69, 172, 252, 238, 39, 134, 59, 128, 236, 27, 240, 80,
	131, 3, 85, 206, 145, 79, 154, 142, 159, 220, 201, 133, 74, 64, 20, 129,
	224, 185, 138, 103, 173, 182, 43, 34, 254, 82, 198, 151, 231, 180, 58, 10,
	118, 26, 102, 12, 50, 132, 22, 191, 136, 111, 162, 179, 45, 4, 148, 108,
	161, 56, 78, 126, 242, 222, 15, 175, 146, 23, 33, 241, 181, 190, 77, 225,
	0, 46, 169, 186, 68, 95, 237, 65, 53, 208, 253, 168, 9, 18, 100, 52,
	116, 184, 160, 96, 109, 37, 30, 106, 140, 104, 150, 5, 204, 117, 112, 84,
}

// RAR20 is the cipher of RAR 2.0: a Feistel network of 32 rounds on blocks of
// 16 bytes. Its key changes with every block of ciphertext.
type RAR20 struct {
	key   [4]uint32
	subst [256]byte
}

// NewRAR20 makes the cipher of a password.
func NewRAR20(password []byte) *RAR20 {
	password = ClampPassword(password)
	c := &RAR20{key: rar20Key, subst: rar20Subst}
	for j := range 256 {
		for i := 0; i < len(password); i += 2 {
			var next byte
			if i+1 < len(password) {
				next = password[i+1]
			}
			n1 := byte(crc32.IEEETable[password[i]-byte(j)])
			n2 := byte(crc32.IEEETable[next+byte(j)])
			for k := 1; n1 != n2; k++ {
				other := byte(int(n1) + i + k)
				c.subst[n1], c.subst[other] = c.subst[other], c.subst[n1]
				n1++
			}
		}
	}
	// A character has at most four bytes.
	var padded [(MaxPasswordChars*4 + BlockSize - 1) / BlockSize * BlockSize]byte
	size := copy(padded[:], password)
	for i := 0; i < size; i += BlockSize {
		c.encryptBlock((*[BlockSize]byte)(padded[i:]))
	}
	return c
}

// Encrypt encrypts whole blocks in place.
func (c *RAR20) Encrypt(data []byte) error {
	if len(data)%BlockSize != 0 {
		return ErrUnaligned
	}
	for ; len(data) > 0; data = data[BlockSize:] {
		c.encryptBlock((*[BlockSize]byte)(data))
	}
	return nil
}

// Decrypt decrypts whole blocks in place.
func (c *RAR20) Decrypt(data []byte) error {
	if len(data)%BlockSize != 0 {
		return ErrUnaligned
	}
	for ; len(data) > 0; data = data[BlockSize:] {
		c.decryptBlock((*[BlockSize]byte)(data))
	}
	return nil
}

func (c *RAR20) blockLen() int   { return BlockSize }
func (c *RAR20) cutBlock() error { return errCut }

func (c *RAR20) encryptBlock(block *[BlockSize]byte) {
	r0, r1, r2, r3 := c.load(block)
	for i := range 32 {
		r0, r1, r2, r3 = r2, r3, r0^c.mixA(r2, r3, i), r1^c.mixB(r2, r3, i)
	}
	c.store(block, r0, r1, r2, r3)
	c.updateKey(block)
}

func (c *RAR20) decryptBlock(block *[BlockSize]byte) {
	saved := *block
	r0, r1, r2, r3 := c.load(block)
	for i := 31; i >= 0; i-- {
		r0, r1, r2, r3 = r2, r3, r0^c.mixA(r2, r3, i), r1^c.mixB(r2, r3, i)
	}
	c.store(block, r0, r1, r2, r3)
	c.updateKey(&saved)
}

func (c *RAR20) load(block *[BlockSize]byte) (r0, r1, r2, r3 uint32) {
	return binary.LittleEndian.Uint32(block[0:]) ^ c.key[0],
		binary.LittleEndian.Uint32(block[4:]) ^ c.key[1],
		binary.LittleEndian.Uint32(block[8:]) ^ c.key[2],
		binary.LittleEndian.Uint32(block[12:]) ^ c.key[3]
}

func (c *RAR20) store(block *[BlockSize]byte, r0, r1, r2, r3 uint32) {
	binary.LittleEndian.PutUint32(block[0:], r2^c.key[0])
	binary.LittleEndian.PutUint32(block[4:], r3^c.key[1])
	binary.LittleEndian.PutUint32(block[8:], r0^c.key[2])
	binary.LittleEndian.PutUint32(block[12:], r1^c.key[3])
}

func (c *RAR20) mixA(r2, r3 uint32, round int) uint32 {
	return c.substitute((r2 + bits.RotateLeft32(r3, 11)) ^ c.key[round&3])
}

func (c *RAR20) mixB(r2, r3 uint32, round int) uint32 {
	return c.substitute((r3 ^ bits.RotateLeft32(r2, 17)) + c.key[round&3])
}

func (c *RAR20) substitute(v uint32) uint32 {
	return uint32(c.subst[byte(v)]) |
		uint32(c.subst[byte(v>>8)])<<8 |
		uint32(c.subst[byte(v>>16)])<<16 |
		uint32(c.subst[byte(v>>24)])<<24
}

func (c *RAR20) updateKey(block *[BlockSize]byte) {
	for i, b := range block {
		c.key[i&3] ^= crc32.IEEETable[b]
	}
}
