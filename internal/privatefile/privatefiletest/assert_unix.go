//go:build !windows

package privatefiletest

import (
	"os"
	"testing"
)

// AssertOwnerOnly verifies the Unix owner-only mode.
func AssertOwnerOnly(t testing.TB, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private file %s permissions = %o, want 600", path, info.Mode().Perm())
	}
}
