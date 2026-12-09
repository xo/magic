package engine

import (
	"syscall"
	"testing"
)

// TestStrerrorWindows checks that the errors of Windows that a file
// function gives have the text of glibc, as file prints them.
func TestStrerrorWindows(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		errno syscall.Errno
		exp   string
	}{
		{syscall.ERROR_FILE_NOT_FOUND, "No such file or directory"},
		{syscall.ERROR_PATH_NOT_FOUND, "No such file or directory"},
		{syscall.ERROR_ACCESS_DENIED, "Permission denied"},
		{267, "Not a directory"},
		{206, "File name too long"},
		{1117, "Input/output error"},
	} {
		if got := strerror(test.errno); got != test.exp {
			t.Errorf("%d: expected %q, got: %q", int(test.errno), test.exp, got)
		}
	}
}
