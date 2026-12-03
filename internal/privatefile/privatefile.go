// Package privatefile creates files with owner-only access before any data is
// written. On Unix this is mode 0600; on Windows the file is created with a
// protected DACL containing only the current user.
package privatefile

import (
	"io/fs"
	"os"
)

// CreateTemp creates a new temporary file in dir. The private protection is in
// place before the returned file accepts writes. The pattern follows
// os.CreateTemp: the final '*' is replaced with a random string.
func CreateTemp(dir, pattern string, perm fs.FileMode) (*os.File, error) {
	return createTemp(dir, pattern, perm)
}

// CreateExclusive creates path with O_EXCL semantics and private protection in
// place before the returned file accepts writes.
func CreateExclusive(path string, perm fs.FileMode) (*os.File, error) {
	return createExclusive(path, perm)
}
