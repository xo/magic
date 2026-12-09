//go:build !unix

package engine

import "io/fs"

const pathIsLinux = false

// rdevOf is 0, because libmagic prints no device numbers on this system.
func rdevOf(fs.FileInfo) uint64 { return 0 }

func rdev(FileInfo) string { return "" }
