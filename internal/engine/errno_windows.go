package engine

import "syscall"

// errnoText holds the texts of glibc for the errors of Windows that a file
// function gives, as the C library maps them to an errno. file prints the
// text of the C library. strerror gives the other errors the text of
// Windows. The numbers are those of winerror.h, which the syscall package
// does not name.
var errnoText = map[syscall.Errno]string{
	2:    "No such file or directory",         // ERROR_FILE_NOT_FOUND
	3:    "No such file or directory",         // ERROR_PATH_NOT_FOUND
	123:  "No such file or directory",         // ERROR_INVALID_NAME
	161:  "No such file or directory",         // ERROR_BAD_PATHNAME
	5:    "Permission denied",                 // ERROR_ACCESS_DENIED
	32:   "Permission denied",                 // ERROR_SHARING_VIOLATION
	33:   "Permission denied",                 // ERROR_LOCK_VIOLATION
	267:  "Not a directory",                   // ERROR_DIRECTORY
	206:  "File name too long",                // ERROR_FILENAME_EXCED_RANGE
	1921: "Too many levels of symbolic links", // ERROR_CANT_RESOLVE_FILENAME
	21:   "Input/output error",                // ERROR_NOT_READY
	23:   "Input/output error",                // ERROR_CRC
	30:   "Input/output error",                // ERROR_READ_FAULT
	1117: "Input/output error",                // ERROR_IO_DEVICE
}
