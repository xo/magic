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
	// them from 64 KiB to 4 MiB, and older formats always have 64 KiB.
	Dictionary int64
	// Solid packs the files as one stream. That makes many small files
	// smaller, but a reader must then unpack all files before the one that it
	// wants. Give RAR 1.3 and RAR 1.5 a level from 1 to 4 with it. At level 5,
	// and at level 0 in RAR 1.3 and 1.5, which packs the same way, a file can
	// break the file after it, as in rars.
	Solid bool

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
	// QuickOpen adds a copy of the headers at the end, so that a reader finds
	// them in one place. It needs RAR 5, and no volumes.
	QuickOpen bool
	// Lock marks the archive so that the programs of RARLAB refuse to change
	// it. It marks every volume of a set.
	Lock bool
	// Recovery is the size of the recovery record in percent of the archive.
	// RAR 5 takes 1 to 1000, and RAR 2.0 to 4.x take 1 to 100. 0 adds no
	// record.
	Recovery int

	// VolumeSize is the most bytes in a volume, for NewVolumeWriter.
	VolumeSize int64

	// MaxMemory is the most bytes that the Writer holds in memory of the files
	// that it got and of the archive that it makes. The rest goes to temporary
	// files. 0 stands for 64 MiB, and a negative number for none. The memory
	// that packing takes is not part of it.
	MaxMemory int64
	// TempDir is the directory of the temporary files. If it is empty, they go
	// where os.CreateTemp puts them.
	TempDir string
	// TempFile makes a temporary file, in place of TempDir. The Writer closes
	// each file once. It never removes one.
	TempFile func() (TempFile, error)
}
