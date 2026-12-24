// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates unpack15_encode and unpack29_encode of src/codec of the
// crate rars, at the commit that docs/upstream/upstreams.tsv names (D74).

package pack

import (
	"bytes"
	"fmt"
)

// Comment codes the text of an archive comment, which has options of its
// own in place of a level. The result can be longer than the text. RAR 2.0 has
// no packed comment here, since rars stores it.
func Comment(f Format, text []byte) ([]byte, error) {
	var out []byte
	switch f {
	case RAR14, RAR15:
		o := optionsForLevel13(DefaultLevel)
		o.priced = false
		_, err := newEncoder13(o).encode(bytes.NewReader(text), int64(len(text)), chunk13, collect(&out))
		return out, err
	case RAR29, RAR30, RAR40:
		in := &input29{r: bytes.NewReader(text), size: int64(len(text))}
		p := parser29{opts: options29{candidates: 256, maxDistance: 1 << 20}}
		// The text is one block, whatever its size.
		_, err := p.blocks(in, max(in.size, 1), new(table29), collect(&out))
		return out, err
	}
	return nil, fmt.Errorf("%w: a packed comment", ErrOption)
}
