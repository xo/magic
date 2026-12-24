// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in LICENSE.
//
// This file translates parts of src/read_session.rs of the crate rars, at the
// commit that docs/upstream/upstreams.tsv names (D74).

package rar

import (
	"io"

	"github.com/xo/magic/compress/rar/internal/codec"
	"github.com/xo/magic/compress/rar/internal/unpack"
)

// decoders holds the decoder of each version, or nil before its first use.
type decoders struct {
	d50 *codec.Decoder50
	// old is the decoder of the version before RAR 5 in oldVersion.
	old        unpacker
	oldVersion byte
}

// unpacker is a decoder of a version before RAR 5.
type unpacker interface {
	io.Reader
	Reset(src io.Reader, p unpack.Params)
	EndedEarly() bool
}

// unpacker gives the decoder of a version before RAR 5, or nil if there is
// none. Another version starts with an empty state.
func (d *decoders) unpacker(version byte) unpacker {
	switch {
	case version == 15 || version == 20:
	case version == 26:
		version = 20
	case version >= 29:
		version = 29
	default:
		return nil
	}
	if d.old == nil || d.oldVersion != version {
		d.oldVersion = version
		switch version {
		case 15:
			d.old = new(unpack.Decoder15)
		case 20:
			d.old = new(unpack.Decoder20)
		case 29:
			d.old = new(unpack.Decoder29)
		}
	}
	return d.old
}
