package rar

import (
	"bytes"
	"io"
	"slices"
)

// checkSFX refuses a program that hides the archive after it from a reader.
func (o *WriterOptions) checkSFX() error {
	if len(o.SFX) == 0 {
		return nil
	}
	sig := sig50
	if o.Format < RAR50 {
		sig = sig15
	}
	b := slices.Concat(o.SFX, []byte(sig))
	_, at, err := findArchive(bytes.NewReader(b), int64(len(b)))
	if err != nil || at != int64(len(o.SFX)) {
		return fault(ErrOption, "a reader cannot find an archive after this program")
	}
	return nil
}

// addSFX writes the program before the archive, or before its first volume.
func (w *Writer) addSFX() error {
	if len(w.opts.SFX) == 0 {
		return nil
	}
	if w.volumes == nil {
		_, err := w.out.Write(w.opts.SFX)
		return err //nolint:wrapcheck // the error of the output, as it is
	}
	create := w.volumes
	w.volumes = func(volume int) (io.WriteCloser, error) {
		out, err := create(volume)
		if err != nil || volume != 0 {
			return out, err
		}
		if _, err := out.Write(w.opts.SFX); err != nil {
			_ = out.Close() // The error of the write is the one that counts.
			return nil, err //nolint:wrapcheck // the error of the output, as it is
		}
		return out, nil
	}
	return nil
}

// volumeSize gives the most bytes of the archive in a volume, without the
// program before it. It can be negative.
func (w *Writer) volumeSize(volume int) int64 {
	size := w.opts.VolumeSize
	if n := len(w.opts.VolumeSizes); n != 0 {
		size = w.opts.VolumeSizes[min(volume, n-1)]
	}
	if volume == 0 {
		size -= int64(len(w.opts.SFX))
	}
	return size
}

// largestVolume gives the size of the largest volume.
func (w *Writer) largestVolume() int64 {
	size := w.opts.VolumeSize
	for _, n := range w.opts.VolumeSizes {
		size = max(size, n)
	}
	return size
}

// checkVolumeSizes refuses sizes of volumes that nothing fits in.
func (o *WriterOptions) checkVolumeSizes() error {
	if len(o.VolumeSizes) != 0 && o.VolumeSize != 0 {
		return fault(ErrOption, "there is a size for all volumes, and one for each")
	}
	bad := len(o.VolumeSizes) == 0 && (o.VolumeSize <= 0 || o.VolumeSize > maxVolume)
	for _, n := range o.VolumeSizes {
		bad = bad || n <= 0 || n > maxVolume
	}
	if bad {
		return fault(ErrOption, "the size of the volumes is out of range")
	}
	return nil
}
