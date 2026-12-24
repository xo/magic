// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This package translates the codes of src/recovery of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74), and changes it: tables of
// packed products take the place of the vector code, and a closed form that of
// the elimination.

// Package reedsolomon holds the two erasure codes of RAR recovery data: a
// Cauchy code over GF(2^16) for RAR 5, and a Reed-Solomon code over GF(2^8) for
// the recovery volumes of RAR 3.
//
// Both come down to a matrix. Each output shard is a sum of input shards, each
// scaled by a cell of the matrix. Sum16 and Sum8 make these sums for a stripe
// of the shards at a time.
package reedsolomon

import "errors"

var (
	// ErrShards reports a number of shards that the field cannot hold.
	ErrShards = errors.New("shard count is invalid")
	// ErrSingular reports equations that do not have one solution.
	ErrSingular = errors.New("recovery matrix is singular")
	// ErrParity reports a number of parity symbols out of range.
	ErrParity = errors.New("parity size is invalid")
	// ErrCodeword reports a codeword or an erasure out of range.
	ErrCodeword = errors.New("codeword size is invalid")
	// ErrErasures reports more erasures than parity symbols.
	ErrErasures = errors.New("too many erasures")
	// ErrDecode reports a codeword that no change at the erasures makes valid.
	ErrDecode = errors.New("decoding the codeword failed")
)
