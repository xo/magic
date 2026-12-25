//go:build race

package rar

import (
	"hash/crc32"
	"testing"
)

// sampled skips three of four cases of a large test under the race detector,
// which makes a case about ten times slower. It picks them by their names. A run
// without the detector has all cases.
func sampled(t *testing.T) {
	t.Helper()
	if crc32.ChecksumIEEE([]byte(t.Name()))%4 != 0 {
		t.Skip("the race detector tests a quarter of the cases")
	}
}
