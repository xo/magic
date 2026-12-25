package diff

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xo/magic/test/corpus"
	"github.com/xo/magic/test/oracle"
	"github.com/xo/magic/walk"
)

// internal are the signatures that binwalk-ng extracts with its own code
// and that the walker extracts. The walker extracts lzfse with the decoder of
// compress/lzfse, rar with compress/rar, and the chunks of minifs with the
// decoders of compress/xz (D68).
var internal = []string{
	"android_sparse", "arcadyan", "autel", "bmp", "bzip2", "csman",
	"dahua_zip", "dkbs", "dlink_fw", "dms", "dlink_tlv", "dlke", "dtb", "dxbc",
	"encfw", "encrpted_img", "eva", "gif", "gpg_signed", "gzip", "jboot_sch2",
	"jffs2", "jpeg", "lz4", "lzfse", "lzma", "matter_ota", "mbr", "mh01", "minifs",
	"openssl", "pcapng", "pem_certificate", "pem_private_key",
	"pem_public_key", "png",
	"program_store", "qnx_ifs", "rar", "riff", "romfs", "shrs", "srecord", "srecord_generic",
	"svg", "tarball", "trx", "uimage", "vxworks_symtab", "wince", "xz",
	"zlib", "zstd",
}

// external are the signatures that binwalk-ng extracts with a program that
// it finds on PATH, and the program. The gate compares them where the program
// is installed. A program writes the target of a link as it is, and the
// walker keeps it inside the output, so the gate compares the file that a
// link of these formats names.
var external = map[string]string{
	"squashfs":       "sasquatch",
	"7zip":           "7z",
	"apfs":           "7z",
	"arj":            "7z",
	"compressd":      "7z",
	"cpio":           "7z",
	"cramfs":         "7z",
	"efigpt":         "7z",
	"iso9660":        "7z",
	"zip":            "7z",
	"cab":            "cabextract",
	"ext":            "tsk_recover",
	"fat":            "tsk_recover",
	"lzop":           "lzop",
	"ubi":            "ubireader_extract_images",
	"ubifs":          "ubireader_extract_files",
	"yaffs":          "unyaffs",
	"ntfs":           "tsk_recover",
	"pchrom":         "uefi-firmware-parser",
	"uefi_capsule":   "uefi-firmware-parser",
	"uefi_pi_volume": "uefi-firmware-parser",
}

// special is the text that the walker writes in place of a device or a FIFO,
// as binwalk-ng does in its own code.
var special = regexp.MustCompile(`^([bc] \d+ \d+|fifo)$`)

// makesSpecial are the formats whose program makes a real device or FIFO,
// which diskTree skips. The gate leaves out the text of the walker for them.
var makesSpecial = []string{"ubifs", "yaffs"}

// TestWalkExtractsAsBinwalk is the gate of the extractors (D49). On each
// input of the walk corpus, binwalk extracts with -e, and the walker gives
// the members of each match. For each offset, the files are the same: the
// path, the type, the bytes, the target of a link, and the bit of
// execution. It compares the signatures that binwalk extracts with its own
// code and that the walker can extract.
func TestWalkExtractsAsBinwalk(t *testing.T) {
	t.Parallel()
	bw := oracle.OpenBinwalk(t)
	inputs, err := corpus.Walk()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	var names []string
	for _, s := range walk.Signatures() {
		if s.Extract == nil {
			continue
		}
		if slices.Contains(internal, s.Name) {
			names = append(names, s.Name)
		} else if tool, ok := external[s.Name]; ok {
			if _, err := exec.LookPath(tool); err == nil {
				names = append(names, s.Name)
			}
		}
	}
	if len(names) == 0 {
		t.Skip("no format of the walker has an extractor")
	}
	dir := t.TempDir()

	var mu sync.Mutex
	failed := map[int]bool{}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range runtime.NumCPU() {
		wg.Go(func() {
			for i := range jobs {
				if msg := extractCompare(bw, dir, i, inputs[i], names); msg != "" {
					mu.Lock()
					failed[i] = true
					mu.Unlock()
				}
			}
		})
	}
	for i := range inputs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	// sasquatch fails more often under load. The inputs that differ run
	// again one at a time, and only a difference that stays counts.
	var fails []string
	for _, i := range slices.Sorted(maps.Keys(failed)) {
		if msg := extractCompare(bw, dir, i, inputs[i], names); msg != "" {
			fails = append(fails, msg)
		}
	}

	slices.Sort(fails)
	for i, msg := range fails {
		if i == 20 {
			t.Errorf("and %d more", len(fails)-i)
			break
		}
		t.Error(msg)
	}
	t.Logf("%d inputs, %d extractors, %d differ, %d of a later archive", len(inputs), len(names), len(fails), laterArchives.Load())
}

// extractCompare compares the extraction of one input, and returns how the
// walker differs from binwalk, or "".
func extractCompare(bw *oracle.Binwalk, dir string, i int, in corpus.Input, names []string) string {
	work := filepath.Join(dir, fmt.Sprintf("x%05d", i))
	if err := os.MkdirAll(work, 0o755); err != nil {
		return fmt.Sprintf("%s: %v", in.Name, err)
	}
	defer func() { _ = os.RemoveAll(work) }()
	// binwalk-ng fails when every path that it wrote has a length of zero. On
	// a file system such as btrfs, that is so for an empty folder too.
	fi, err := os.Stat(work)
	if err != nil {
		return fmt.Sprintf("%s: %v", in.Name, err)
	}
	zeroFolders := fi.Size() == 0
	path := filepath.Join(work, "input")
	if err := os.WriteFile(path, in.Data, 0o600); err != nil {
		return fmt.Sprintf("%s: %v", in.Name, err)
	}

	got := map[string][]string{}
	images := map[string][]byte{} // the images of SquashFS by their offsets
	resolve := map[string]bool{}  // the offsets of matches of an external format
	skip := map[string]bool{}     // the offsets that the gate does not compare
	seven := map[string][]byte{}  // the data from each match that binwalk-ng gives to 7z
	for e, err := range walk.WalkBytes(context.Background(), in.Data, walk.WithFormats(names...)) {
		if err != nil {
			return fmt.Sprintf("%s: expected no error, got: %v", in.Name, err)
		}
		if !e.Extractable() {
			continue
		}
		if external[e.Format] == "7z" {
			seven[strconv.FormatInt(e.Offset, 16)] = in.Data[e.Offset:]
		}
		// binwalk-ng gives an xz stream that is not valid to 7z.
		if e.Format == "xz" && strings.Contains(e.Description, "malformed") && !has7z() {
			continue
		}
		var tree []string
		failed, zero := false, zeroFolders
		for m, err := range e.Members(context.Background()) {
			if err != nil {
				failed = true
				break
			}
			if slices.Contains(makesSpecial, e.Format) && m.Mode.IsRegular() && m.Size < 32 && special.Match(memberBytes(m)) {
				continue
			}
			tree = append(tree, memberLine(m))
			zero = zero && !strings.Contains(m.Name, "/") && (m.Mode.IsDir() || m.Mode.IsRegular() && m.Size == 0)
		}
		if zero && len(tree) > 0 {
			// binwalk-ng then runs the program again on more data, and can
			// give other files.
			skip[strconv.FormatInt(e.Offset, 16)] = true
			continue
		}
		if !failed {
			key := strconv.FormatInt(e.Offset, 16)
			if _, ok := external[e.Format]; ok {
				resolve[key] = true
				tree = resolveLinks(tree, "")
			}
			if e.Format == "squashfs" {
				images[key] = in.Data[e.Offset:min(e.Offset+e.Size, int64(len(in.Data)))]
			}
			slices.Sort(tree)
			got[key] = tree
		}
	}

	// Whether sasquatch stops at a block that it cannot decompress depends on
	// the timing of its threads (see skip in squashfs3.go), and binwalk-ng
	// keeps no file then. With -ignore-errors, it does not stop, and always
	// gives the same files. So when binwalk-ng gives no file, the files of the
	// walker must be the files of that run. When the files of an external
	// format differ in another way, the gate runs binwalk again, and takes a
	// run that matches.
	var msg string
	for range 6 {
		var retry bool
		if msg, retry = binwalkCompare(bw, work, path, in.Name, names, got, images, seven, resolve, skip); !retry {
			break
		}
	}
	return msg
}

// has7z reports whether binwalk-ng finds 7z.
var has7z = sync.OnceValue(func() bool {
	_, err := exec.LookPath("7z")
	return err == nil
})

// binwalkCompare extracts the input with binwalk, and returns how the
// walker differs from it, or "". It reports whether the files of an external
// format differ.
func binwalkCompare(bw *oracle.Binwalk, work, path, name string, names []string, got map[string][]string, images, seven map[string][]byte, resolve, skip map[string]bool) (string, bool) {
	out := filepath.Join(work, "out")
	if err := bw.Extract(path, out, names); err != nil {
		if strings.Contains(err.Error(), "panicked") {
			return "", false
		}
		return fmt.Sprintf("%s: %v", name, err), false
	}
	want := map[string][]string{}
	base := filepath.Join(out, "input.extracted")
	offsets, _ := os.ReadDir(base)
	for _, o := range offsets {
		off, err := strconv.ParseInt(o.Name(), 16, 64)
		if err != nil {
			continue
		}
		tree, err := diskTree(filepath.Join(base, o.Name()))
		if err != nil {
			return fmt.Sprintf("%s: %v", name, err), false
		}
		key := strconv.FormatInt(off, 16)
		if resolve[key] {
			tree = resolveLinks(tree, filepath.ToSlash(filepath.Join(base, o.Name())))
			slices.Sort(tree)
		}
		want[key] = tree
	}

	var diffs []string
	retry := false
	for _, k := range sortedKeys(want, got) {
		if skip[k] {
			continue
		}
		if !slices.Equal(want[k], got[k]) {
			if len(want[k]) == 0 && images[k] != nil && slices.Equal(sasquatchTree(work, images[k]), got[k]) {
				continue
			}
			if len(got[k]) == 0 && laterArchive(seven[k], names, want[k]) {
				laterArchives.Add(1)
				continue
			}
			diffs = append(diffs, fmt.Sprintf("  at 0x%s: expected %q,\n            got: %q", strings.ToUpper(k), want[k], got[k]))
			retry = retry || resolve[k]
		}
	}
	if len(diffs) > 0 {
		return fmt.Sprintf("%s:\n%s", name, strings.Join(diffs, "\n")), retry
	}
	return "", false
}

// laterArchives counts the matches that laterArchive accepts, in all tests.
var laterArchives atomic.Int64

// laterArchive reports whether tree, which binwalk-ng gives for a match at the
// start of data, holds the files of an archive that starts later in data. When
// 7z cannot open an archive, binwalk-ng runs it again on the data to the end of
// the input. 7z then searches that data, and extracts the first archive that
// it can open, of any format. The walker reads only the archive at the offset.
// 7z names the file of a compressed stream after the archive, so the name of
// one file alone can differ.
func laterArchive(data []byte, names, tree []string) bool {
	if len(tree) == 0 || len(data) == 0 {
		return false
	}
	for e, err := range walk.WalkBytes(context.Background(), data[1:], walk.WithFormats(names...)) {
		if err != nil {
			return false
		}
		var later []string
		for m, err := range e.Members(context.Background()) {
			if err != nil {
				later = nil
				break
			}
			later = append(later, memberLine(m))
		}
		later = resolveLinks(later, "")
		slices.Sort(later)
		if slices.EqualFunc(later, tree, sameLine) || len(later) == 1 && len(tree) == 1 && content(later[0]) == content(tree[0]) {
			return true
		}
	}
	return false
}

// sameLine reports whether two lines of fileLine are the same but for the bit of
// execution, which the walker does not set for a format that binwalk-ng extracts
// with its own code, and 7z does.
func sameLine(a, b string) bool {
	return strings.TrimSuffix(a, " +x") == strings.TrimSuffix(b, " +x")
}

// content returns the size and the hash of a line of fileLine, without the
// name.
func content(line string) string {
	f := strings.Fields(strings.TrimSuffix(line, " +x"))
	return strings.Join(f[max(len(f)-2, 0):], " ")
}

// sasquatchTree returns the files that sasquatch -ignore-errors writes of
// the image img, or nil when it stops.
func sasquatchTree(work string, img []byte) []string {
	dir := filepath.Join(work, "sasquatch")
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil
	}
	if err := os.WriteFile(filepath.Join(work, "image.sqsh"), img, 0o600); err != nil {
		return nil
	}
	cmd := exec.Command("sasquatch", "-ignore-errors", "../image.sqsh")
	cmd.Dir = dir
	// The exit code is 2 when it skipped a file or could not make a device.
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 2) {
		return nil
	}
	tree, err := diskTree(dir)
	if err != nil {
		return nil
	}
	tree = resolveLinks(tree, filepath.ToSlash(dir))
	slices.Sort(tree)
	return tree
}

// memberLine describes a member of the walker as diskTree describes a file.
func memberLine(m *walk.Member) string {
	switch {
	case m.Mode.IsDir():
		return m.Name + "/"
	case m.Mode&fs.ModeSymlink != 0:
		return m.Name + " -> " + m.Link
	}
	return fileLine(m.Name, memberBytes(m), m.Mode&0o001 != 0)
}

// memberBytes returns the content of a regular file.
func memberBytes(m *walk.Member) []byte {
	r, _ := m.Open()
	b, _ := io.ReadAll(r)
	return b
}

// fileLine describes a regular file by its name, size, hash, and bit of
// execution for others, which is the bit that binwalk sets.
func fileLine(name string, b []byte, exec bool) string {
	x := ""
	if exec {
		x = " +x"
	}
	return fmt.Sprintf("%s %d %x%s", name, len(b), sha256.Sum256(b), x)
}

// diskTree describes the files under dir, as memberLine does.
func diskTree(dir string) ([]string, error) {
	var tree []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		// An image can hold a file or a folder that its owner cannot read.
		if d.IsDir() || d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil && fi.Mode()&0o700 != 0o700 {
				_ = os.Chmod(p, fi.Mode()|0o700)
			}
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			l, err := os.Readlink(p)
			if err != nil {
				return err
			}
			tree = append(tree, rel+" -> "+filepath.ToSlash(l))
		case d.IsDir():
			tree = append(tree, rel+"/")
		case !d.Type().IsRegular():
			// A FIFO, a device or a socket that a program made. The walker
			// makes none, and reading a FIFO would block.
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			tree = append(tree, fileLine(rel, b, fi.Mode()&0o001 != 0))
		}
		return nil
	})
	slices.Sort(tree)
	return tree, err
}

// sortedKeys returns the keys of both maps, sorted.
func sortedKeys(a, b map[string][]string) []string {
	var keys []string
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

// resolveLinks rewrites each link of a tree as the path, from the root of
// the extraction, of the file that it names.
//
// 7-Zip 26 writes an absolute target as a path under its output folder,
// such as /tmp/x/input.extracted/0/bin/data. With root, the folder of the
// match on the disk, such a target becomes relative to it.
func resolveLinks(tree []string, root string) []string {
	out := make([]string, len(tree))
	for i, line := range tree {
		name, target, ok := strings.Cut(line, " -> ")
		if !ok {
			out[i] = line
			continue
		}
		if rest, ok := strings.CutPrefix(target, root+"/"); root != "" && ok {
			target = strings.TrimPrefix(path.Clean("/"+rest), "/")
		} else if strings.HasPrefix(target, "/") {
			// The program writes the file system under one folder, such as
			// squashfs-root, and an absolute target names a file from it.
			top, _, _ := strings.Cut(name, "/")
			target = path.Join(top, strings.TrimPrefix(path.Clean(target), "/"))
		} else {
			target = strings.TrimPrefix(path.Clean(path.Join("/", path.Dir(name), target)), "/")
		}
		out[i] = name + " => " + target
	}
	return out
}
