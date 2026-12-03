//go:build !windows

package privatefile

import (
	"fmt"
	"io/fs"
	"os"
)

func createTemp(dir, pattern string, perm fs.FileMode) (*os.File, error) {
	file, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := secure(file, perm); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	return file, nil
}

func createExclusive(path string, perm fs.FileMode) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return nil, err
	}
	if err := secure(file, perm); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return file, nil
}

func secure(file *os.File, perm fs.FileMode) error {
	if err := file.Chmod(perm); err != nil {
		return fmt.Errorf("secure private file: %w", err)
	}
	return nil
}
