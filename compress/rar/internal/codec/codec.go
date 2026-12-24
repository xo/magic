// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This package translates src/codec of the crate rars, at the commit that
// docs/upstream/upstreams.tsv names (D74), and changes it: rars pushes the
// output of a member to a writer, and the decoders here are read from.

// Package codec holds the decoders of the compressed data of RAR archives.
package codec

import (
	"errors"
	"fmt"
	"io"
)

// ErrCorrupt reports data that the format does not allow. The errors of a
// decoder wrap it with the fault.
var ErrCorrupt = errors.New("corrupt data")

// ErrTruncated reports a stream that ends before its member does.
var ErrTruncated = fmt.Errorf("%w: the packed data is truncated", ErrCorrupt)

// corrupt makes the error of one fault.
func corrupt(fault string) error {
	return fmt.Errorf("%w: %s", ErrCorrupt, fault)
}

// truncated turns the end of the input into ErrTruncated, and keeps every
// other error of the reader.
func truncated(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return err
}

// isCorrupt tells whether the data is at fault, and not its reader.
func isCorrupt(err error) bool {
	return errors.Is(err, ErrCorrupt)
}
