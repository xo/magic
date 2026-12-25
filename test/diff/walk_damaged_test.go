package diff

import (
	"os"
	"os/exec"
	"testing"
)

// TestWalkDamagedArchives changes bytes of the samples of ZIP, CPIO and
// ISO 9660, and compares the files of the walker with what binwalk-ng writes,
// which runs 7z. The rules of 7z for a damaged header are not written down, so
// the samples find them. It skips without 7z.
func TestWalkDamagedArchives(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("no 7z: install p7zip")
	}
	const copies = 60
	for _, test := range []struct {
		file, format string
		start        int
	}{
		{"zip-1.bin", "zip", 1000},
		{"zip-2.bin", "zip", 0},
		{"cpio-1.bin", "cpio", 0},
		{"cpio-2.bin", "cpio", 1400},
		{"iso9660-3.bin", "iso9660", 32 << 10},
	} {
		t.Run(test.file, func(t *testing.T) {
			t.Parallel()
			b, err := os.ReadFile("../corpus/testdata/walk/" + test.file)
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			compareBinwalk(t, b, test.format, test.start, copies)
		})
	}
}
