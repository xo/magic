package rar

import (
	"io"
	"time"
)

// ReaderOptions holds the options of a Reader. The zero value and nil have the
// defaults.
type ReaderOptions struct {
	// Password opens an encrypted archive. RAR uses the first 127 characters
	// of it.
	Password string
	// VM lets a file of RAR 2.9 to 4.x run a program of its own as a filter.
	// Without it, such a file gives ErrUnsupported. The filters that RAR
	// writes do not need it.
	VM bool
	// MaxDictionary refuses a file of RAR 5 with a larger dictionary, with
	// ErrUnsupported. 0 is no limit. The reader takes memory for a dictionary
	// as the file fills it, and RAR 7 can declare 1 TiB.
	MaxDictionary int64
}

// Volume is one volume of an archive.
type Volume struct {
	R    io.ReaderAt
	Size int64
}

// defaultMemory is the memory of a Writer whose options name none.
const defaultMemory = 64 << 20

// WriterOptions holds the options of a Writer. The zero value and nil have the
// defaults: RAR 5 at level 3.
type WriterOptions struct {
	// Format is the version of the archive. 0 stands for RAR50.
	Format Format
	// Level is how hard to pack, from 1 to 5. 0 stands for the default of the
	// format, which is 3 in RAR 5.
	Level int
	// Store keeps the files as they are, without packing.
	Store bool
	// Dictionary is the size of the dictionary in bytes. 0 fits one to the
	// files. RAR 5 has powers of two from 128 KiB to 4 GiB, RAR 2.0 to 4.x have
	// them from 64 KiB to 4 MiB, and older formats always have 64 KiB. RAR 7
	// also has 33 to 63 times a power of two, from 4 KiB on. rar 7.30 unpacks
	// none over 64 GiB, and none over 4 GiB unless its switch -mdx allows it.
	Dictionary int64
	// Solid packs the files as one stream. That makes many small files
	// smaller, but a reader must then unpack all files before the one that it
	// wants. Give RAR 1.3 and RAR 1.5 a level from 1 to 4 with it. At level 5,
	// and at level 0 in RAR 1.3 and 1.5, which packs the same way, a file can
	// break the file after it, as in rars. FileHeader.SolidStart starts a new
	// stream.
	Solid bool
	// SolidByVolume also starts a new stream for each volume, at the first file
	// after the one that ended in that volume. A reader can then unpack a
	// volume without all volumes before it, but for a file that is in both. It
	// needs RAR 2.0, and changes only a solid archive in volumes.
	SolidByVolume bool
	// Coding is the way to pack files of RAR 2.9 to 4.x.
	Coding Coding
	// Filter is a filter for the files. A solid archive of RAR 5 has no choice
	// but FilterAuto and FilterNone. The formats before RAR 2.9 have no filters.
	Filter Filter

	// Password encrypts the data of the files. RAR uses the first 127
	// characters of it. The names, the comments and the sizes stay readable
	// unless EncryptHeaders is set.
	Password string
	// EncryptHeaders encrypts everything but the version of the archive. It
	// needs a password, and RAR 2.9 or later.
	EncryptHeaders bool

	// Comment is the comment of the archive.
	Comment string
	// Name is the original name of the archive, and Created is when it was
	// made. The archive holds both or neither: Created is the current time if
	// it is zero. They need RAR 5.
	Name    string
	Created time.Time
	// BLAKE2sp adds this hash of each file to its CRC32. It needs RAR 5.
	BLAKE2sp bool
	// NoCRC32 leaves the CRC32 of the files out, so that BLAKE2sp is their only
	// checksum. It needs BLAKE2sp.
	NoCRC32 bool
	// QuickOpen adds a copy of the headers at the end, so that a reader finds
	// them in one place. Each volume has a copy of its own headers. It needs
	// RAR 5.
	QuickOpen bool
	// QuickOpenAbove keeps small files out of that copy: it has only the files
	// whose packed data in the volume is larger than this many bytes. rar does
	// this with 4096 unless its switch -qo+ asks for all files. 0 lists all.
	QuickOpenAbove int64
	// Lock marks the archive so that the programs of RARLAB refuse to change
	// it. It marks every volume of a set.
	Lock bool
	// Recovery is the size of the recovery record in percent of the archive.
	// RAR 5 takes 1 to 1000, and RAR 2.0 to 4.x take 1 to 100. 0 adds no
	// record.
	Recovery int

	// VolumeSize is the most bytes in a volume, for NewVolumeWriter.
	VolumeSize int64
	// VolumeSizes takes the place of VolumeSize if the volumes have different
	// sizes. The first size is for the first volume. The last size is for all
	// volumes after it too.
	VolumeSizes []int64
	// VolumeName takes the place of Name in volumes. It gives the original name
	// of each volume. The first one is 0. It needs RAR 5.
	VolumeName func(volume int) string
	// PartNames tells rar that the files of the volumes of RAR 2.9 to 4.x are
	// a.part1.rar, a.part2.rar and so on. Without it, rar looks for a.rar,
	// a.r00, a.r01 and so on. RAR 5 always has the first form. The function
	// that creates the volumes makes the names.
	PartNames bool

	// SFX is a program to write before the archive, which makes the archive
	// extract itself. The package has no such program: RARLAB has one for each
	// system, such as default.sfx. In volumes, the program goes in the first
	// one, and counts toward its size. It needs RAR 1.5, but the programs of rar
	// 7.30 read only RAR 5 and RAR 7.
	//
	// The recovery record protects the program too. To take the program away,
	// cut Reader.SFXSize bytes from the start. A recovery record does not fit
	// the archive after that.
	SFX []byte

	// MaxMemory is the most bytes that the Writer holds in memory of the files
	// that it got and of the archive that it makes. The rest goes to temporary
	// files. 0 stands for 64 MiB, and a negative number for none. The memory
	// that packing takes is not part of it.
	MaxMemory int64
	// Goroutines is the most goroutines that pack at the same time while Close
	// runs. 0 and 1 stand for the one that calls Close. runtime.GOMAXPROCS(0) is
	// a good number for the fastest result. The archive has the same bytes with
	// any number.
	//
	// The files of an archive that is not solid are packed at the same time. In
	// RAR 5 and RAR 7, the parts of one file are too, and in RAR 2.9 to 4.x the
	// ways to pack a file that the Writer compares. These two also make a solid
	// archive faster. RAR 1.3 to 2.0 gain only from several files that are not
	// solid. Each goroutine takes memory for packing. Files that are packed
	// before their turn count toward MaxMemory, and can need up to four
	// temporary files for each goroutine.
	Goroutines int
	// TempDir is the directory of the temporary files. If it is empty, they go
	// where os.CreateTemp puts them.
	TempDir string
	// TempFile makes a temporary file, in place of TempDir. The Writer closes
	// each file once. It never removes one. With Goroutines, the calls can come
	// from other goroutines, but never two at the same time, and one file can
	// get several calls of ReadAt at the same time.
	TempFile func() (TempFile, error)
}
