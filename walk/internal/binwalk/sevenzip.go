//go:build amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x || sparc64 || wasm

package binwalk

import "strings"

// SevenZipPath returns the path that 7z writes for the path of an item in an
// archive. 7z drops each part "", "." and "..", so ".." does not go up. A
// file whose last part is one of these gets the name "_", and a folder does
// not. The path of the root folder is "".
func SevenZipPath(name string, dir bool) string {
	var parts []string
	dropped := false // the last part
	for p := range strings.SplitSeq(name, "/") {
		if dropped = p == "" || p == "." || p == ".."; !dropped {
			parts = append(parts, p)
		}
	}
	if dropped && !dir {
		parts = append(parts, "_")
	}
	return strings.Join(parts, "/")
}
