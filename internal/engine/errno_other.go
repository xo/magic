//go:build !unix && !windows

package engine

import "syscall"

// errnoText is empty, because strerror reads the errors of this system as
// errors of fs.
var errnoText = map[syscall.Errno]string{}
