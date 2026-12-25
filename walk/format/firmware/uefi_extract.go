//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package firmware

import (
	"errors"
	"path"

	"github.com/xo/magic/compress"
	"github.com/xo/magic/walk"
	"github.com/xo/magic/walk/internal/uefi"
)

// extractUEFI writes what uefi-firmware-parser writes for the image at off.
// binwalk-ng runs that program for uefi_pi_volume, uefi_capsule and pchrom.
// An image with LZMA data needs the decoder of LZMA, which
// github.com/xo/magic/compress/xz registers. Without it, the extraction
// fails.
func extractUEFI(data []byte, off int, out *walk.Output) walk.Extraction {
	files, err := uefi.Extract(data[off:], decodeLZMA)
	if err != nil || len(files) == 0 {
		return walk.Extraction{}
	}
	if out != nil {
		for _, f := range files {
			if dir := path.Dir(f.Name); dir != "." && !out.CreateDirectory(dir) || !out.CreateFile(f.Name, f.Data) {
				return walk.Extraction{}
			}
		}
	}
	return walk.Extraction{OK: true}
}

var errLZMALimit = errors.New("firmware: LZMA data over the limit")

// limitWriter keeps at most limit bytes.
type limitWriter struct {
	b     []byte
	limit int
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit-len(w.b) {
		return 0, errLZMALimit
	}
	w.b = append(w.b, p...)
	return len(p), nil
}

// decodeLZMA decodes a stream of LZMA with its header, up to limit bytes.
func decodeLZMA(src []byte, limit int) ([]byte, error) {
	dec, ok := compress.LookupStream(compress.LZMA)
	if !ok {
		return nil, uefi.ErrNoLZMA
	}
	w := &limitWriter{limit: limit}
	_, err := dec(src, w)
	return w.b, err
}
