//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package archive

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// szIDAES is the identifier of the coder 7zAES: AES-256 in CBC mode, with a
// key that comes from a password.
const szIDAES = "\x06\xF1\x07\x01"

// szPassword is the password that binwalk-ng gives to 7z: two apostrophes,
// in UTF-16 with the low byte first. binwalk-ng wants to give an empty
// password, and quotes it as for a shell. It uses no shell, so 7z gets the
// quotes. An archive with another password gives what the wrong key gives, as
// in binwalk-ng.
const szPassword = "'\x00'\x00"

// szMaxRounds is the most rounds of SHA-256 for the keys of one archive. 7z
// makes a key with 1<<19 rounds, and 7-Zip 26.06 rejects more than 1<<24. It
// limits one key, and the walker limits all of the keys of an archive, so
// that an archive with many keys does not take hours.
const szMaxRounds = 1 << 24

// szKeys holds the keys of an archive by the first properties of the coder:
// the count of rounds and the salt.
type szKeys struct {
	keys   map[string][]byte
	rounds int
}

// key returns the key for 1<<power rounds and salt, and false past the limit.
// The key is the SHA-256 of all rounds together: each one is the salt, the
// password and the number of the round in 8 bytes, the low byte first. With
// a power of 63, the key is the salt and the password with no hash.
func (k *szKeys) key(power byte, salt []byte) ([]byte, bool) {
	const noHash = 63
	if power == noHash {
		key := make([]byte, sha256.Size)
		copy(key[copy(key, salt):], szPassword)
		return key, true
	}
	id := string(append([]byte{power}, salt...))
	if key, ok := k.keys[id]; ok {
		return key, true
	}
	if power > 24 || k.rounds+1<<power > szMaxRounds {
		return nil, false
	}
	k.rounds += 1 << power
	// A block of rounds at a time is faster than one round at a time.
	h := sha256.New()
	buf := make([]byte, 0, 8<<10)
	for i := range uint64(1) << power {
		buf = append(append(buf, salt...), szPassword...)
		buf = binary.LittleEndian.AppendUint64(buf, i)
		if len(buf) > cap(buf)-64 {
			h.Write(buf)
			buf = buf[:0]
		}
	}
	h.Write(buf)
	key := h.Sum(nil)
	if k.keys == nil {
		k.keys = map[string][]byte{}
	}
	k.keys[id] = key
	return key, true
}

// szAESProps reads the properties of the coder: the power of the count of
// rounds in the low 6 bits of the first byte, then the sizes of the salt and
// of the IV, up to 16 each, and then the two. The high bits of the first byte
// add 1 to each size.
func szAESProps(p []byte) (power byte, salt, iv []byte, ok bool) {
	if len(p) == 0 {
		return 0, nil, nil, false
	}
	power = p[0] & 0x3F
	if p[0]&0xC0 == 0 {
		return power, nil, nil, len(p) == 1
	}
	if len(p) < 2 {
		return 0, nil, nil, false
	}
	salts, ivs := int(p[0]>>7+p[1]>>4), int(p[0]>>6&1+p[1]&0x0F)
	if len(p) != 2+salts+ivs {
		return 0, nil, nil, false
	}
	return power, p[2 : 2+salts], p[2+salts:], true
}

// decode is the coder 7zAES. It writes size bytes of the decrypted data.
func (k *szKeys) decode(c *szCoder, streams [][]byte, size int, w io.Writer) error {
	if len(streams) != 1 {
		return errSevenZip
	}
	in := streams[0]
	power, salt, iv, ok := szAESProps(c.props)
	if !ok || size > len(in) || len(in)%aes.BlockSize != 0 {
		return errSevenZip
	}
	key, ok := k.key(power, salt)
	if !ok {
		return errSevenZip
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("making the key of 7zAES: %w", err)
	}
	var full [aes.BlockSize]byte
	copy(full[:], iv)
	dec := cipher.NewCBCDecrypter(block, full[:])
	buf := make([]byte, 32<<10)
	for size > 0 {
		n := copy(buf, in)
		dec.CryptBlocks(buf[:n], in[:n])
		in = in[n:]
		n = min(n, size)
		size -= n
		if _, err := w.Write(buf[:n]); err != nil {
			return fmt.Errorf("writing the decrypted data: %w", err)
		}
	}
	return nil
}
