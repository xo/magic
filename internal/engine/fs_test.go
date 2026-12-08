package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// TestStrerror checks that an error of the system has the text of the C
// library on every system, as file prints it, and not the text of Windows.
func TestStrerror(t *testing.T) {
	t.Parallel()
	_, err := os.Open(filepath.Join(t.TempDir(), "missing"))
	if err == nil {
		t.Fatal("expected an error, got: nil")
	}
	if exp, got := "No such file or directory", strerror(err); got != exp {
		t.Errorf("expected %q, got: %q", exp, got)
	}
	if exp, got := "Success", strerror(nil); got != exp {
		t.Errorf("expected %q, got: %q", exp, got)
	}
}
