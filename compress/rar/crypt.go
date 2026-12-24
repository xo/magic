// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/rar50.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"errors"
	"io"

	"github.com/xo/magic/compress/rar/internal/crypto"
)

// keyCache keeps the keys of the password of a reader.
type keyCache = crypto.KeyCache

// keys50 holds the keys of an encrypted header or file of RAR 5.
type keys50 struct{ *crypto.Keys50 }

// decryptHeader decrypts a header, or whole blocks from its start. The
// initialization vector is before it.
func (k *keys50) decryptHeader(b []byte) ([]byte, error) {
	c := crypto.NewRAR50(&k.Key, (*[16]byte)(b))
	if err := c.Decrypt(b[16:]); err != nil {
		return nil, cryptError(err)
	}
	return b[16:], nil
}

// reader decrypts the data of a file.
func (k *keys50) reader(r io.Reader, iv [16]byte) io.Reader {
	return crypto.NewReader(r, crypto.NewRAR50(&k.Key, &iv))
}

// headerKeys makes the keys of the headers from the encryption header.
func (p *parser50) headerKeys(b *block50) (*keys50, error) {
	f := fields{b: b.body}
	version := f.vint()
	flags := f.vint()
	count := f.bytes(1)
	salt := f.bytes(16)
	var check []byte
	if flags&1 != 0 {
		check = f.bytes(12)
	}
	switch {
	case f.err != nil:
		return nil, f.err
	case version != 0:
		return nil, fault(ErrUnsupported, "an unknown version of the encryption")
	case f.more():
		return nil, fault(ErrFormat, "the encryption header has more bytes than fields")
	case p.opts.Password == "":
		return nil, fault(ErrPassword, "the headers are encrypted")
	}
	return deriveKeys50(p.cache, p.opts.Password, (*[16]byte)(salt), count[0], check)
}

// deriveKeys50 makes the keys of a password, and checks the password if check
// is not nil.
func deriveKeys50(cache *keyCache, password string, salt *[16]byte, count byte, check []byte) (*keys50, error) {
	keys, err := cache.RAR50([]byte(password), salt, count)
	if err != nil {
		return nil, cryptError(err)
	}
	if check != nil {
		if err := keys.CheckPassword((*[12]byte)(check)); err != nil {
			return nil, cryptError(err)
		}
	}
	return &keys50{keys}, nil
}

// fileKeys makes the keys of an encrypted file.
func (r *Reader) fileKeys(f *file50) (*keys50, error) {
	if r.opts.Password == "" {
		return nil, fault(ErrPassword, "the file is encrypted")
	}
	if err := checkCrypt50(f); err != nil {
		return nil, err
	}
	var check []byte
	if f.crypt.check != nil {
		check = f.crypt.check[:]
	}
	return deriveKeys50(&r.cache, r.opts.Password, &f.crypt.salt, f.crypt.count, check)
}

// checkCrypt50 refuses an encryption that the package does not have.
func checkCrypt50(f *file50) error {
	if f.crypt == nil {
		return nil
	}
	if f.crypt.version != 0 {
		return fault(ErrUnsupported, "an unknown version of the encryption")
	}
	if f.crypt.count > crypto.MaxKDFCount {
		return &faultError{kind: ErrFormat, err: crypto.ErrKDFCount}
	}
	return nil
}

// cryptError puts an error of the ciphers under an error of the package.
func cryptError(err error) error {
	kind := ErrFormat
	switch {
	case errors.Is(err, crypto.ErrPassword):
		return ErrWrongPassword
	case errors.Is(err, crypto.ErrVersion):
		kind = ErrUnsupported
	case errors.Is(err, crypto.ErrPasswordEncoding):
		kind = ErrWrongPassword
	}
	return &faultError{kind: kind, err: err}
}
