// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/key_cache.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package crypto

import "sync"

// KeyCache keeps the keys of each password and salt, because a derivation is
// slow by design. One archive or one read session holds it, and it is safe for
// concurrent use. The zero value is ready. A nil cache derives every time.
type KeyCache struct {
	mu    sync.Mutex
	rar30 map[cacheKey]*cached[*RAR30]
	rar50 map[cacheKey]*cached[*Keys50]
}

type cacheKey struct {
	password string
	salt     [16]byte
	// The length of the salt for RAR 3, and the count for RAR 5.
	count byte
}

// cached is a value that the first caller derives. The others wait for it.
type cached[T any] struct {
	once  sync.Once
	value T
	err   error
}

func lookup[T any](mu *sync.Mutex, entries *map[cacheKey]*cached[T], key cacheKey) *cached[T] {
	mu.Lock()
	defer mu.Unlock()
	entry := (*entries)[key]
	if entry == nil {
		if *entries == nil {
			*entries = make(map[cacheKey]*cached[T])
		}
		entry = new(cached[T])
		(*entries)[key] = entry
	}
	return entry
}

// RAR30 gives a cipher at its start for a password and a salt, which can be
// nil. Every call gives another cipher, so callers never share a chain.
func (k *KeyCache) RAR30(password []byte, salt *[8]byte) (*RAR30, error) {
	if k == nil {
		return NewRAR30(password, salt)
	}
	key := cacheKey{password: string(password)}
	if salt != nil {
		key.count = byte(copy(key.salt[:], salt[:]))
	}
	entry := lookup(&k.mu, &k.rar30, key)
	entry.once.Do(func() { entry.value, entry.err = NewRAR30(password, salt) })
	if entry.err != nil {
		return nil, entry.err
	}
	return entry.value.Clone(), nil
}

// RAR50 gives the keys of a password, a salt and a count. Callers must not
// change them.
func (k *KeyCache) RAR50(password []byte, salt *[16]byte, count byte) (*Keys50, error) {
	if k == nil {
		return DeriveRAR50(password, salt, count)
	}
	key := cacheKey{password: string(password), salt: *salt, count: count}
	entry := lookup(&k.mu, &k.rar50, key)
	entry.once.Do(func() { entry.value, entry.err = DeriveRAR50(password, salt, count) })
	return entry.value, entry.err
}
