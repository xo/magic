//go:build unix

package engine

import "testing"

func TestSplitDev(t *testing.T) {
	t.Parallel()
	tests := []struct {
		goos         string
		dev          uint64
		major, minor int64
	}{
		{"linux", 0x45612378, 0x123, 0x45678},
		{"android", 0x45612378, 0x123, 0x45678},
		{"darwin", 0x12345678, 0x12, 0x345678},
		{"netbsd", 0x45612378, 0x123, 0x45678},
		{"openbsd", 0x34561278, 0x12, 0x345678},
		{"dragonfly", 0x34561278, 0x12, 0x34560078},
		{"illumos", 7<<32 | 9, 7, 9},
		{"aix", 7<<32 | 9, 7, 9},
		{"other", 0x1234, 0x12, 0x34},
	}
	for _, test := range tests {
		major, minor := splitDev(test.goos, test.dev)
		if major != test.major || minor != test.minor {
			t.Errorf("%s: expected %d/%d, got: %d/%d", test.goos, test.major, test.minor, major, minor)
		}
	}
}
