//go:build darwin

package endpointservice

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinIPCDirectoryWithDaemonUmask(t *testing.T) {
	parent := t.TempDir()
	directory := filepath.Join(parent, "socket")
	previous := unix.Umask(0o077)
	err := prepareDarwinIPCDirectory(directory)
	unix.Umask(previous)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("socket directory is inaccessible to the desktop user: %v", err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(directory, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareDarwinIPCDirectory(link); err == nil {
		t.Fatal("accepted symlink as socket directory")
	}
	info, err = os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("changed symlink destination: %v", err)
	}
	if err := os.Chmod(directory, 0o772); err != nil {
		t.Fatal(err)
	}
	if err := prepareDarwinIPCDirectory(directory); err == nil {
		t.Fatal("accepted a socket directory that another user could write")
	}
}
