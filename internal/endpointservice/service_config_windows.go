//go:build windows

package endpointservice

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// VerifyWindowsServiceConfig protects the LocalSystem configuration entry
// against a writable file or directory planted before the first enrollment.
func VerifyWindowsServiceConfig(path string) error {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return err
	}
	expected := filepath.Join(programData, "OpenSoha", "Soha", "service.json")
	if !strings.EqualFold(filepath.Clean(path), expected) {
		return errors.New("unexpected Windows service configuration location")
	}
	installer, _, _, err := windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
	if err != nil {
		return err
	}
	for candidate := path; !strings.EqualFold(candidate, programData); candidate = filepath.Dir(candidate) {
		if err := verifyEAPExecutablePath(candidate, installer); err != nil {
			return fmt.Errorf("the Windows service configuration needs a protected ProgramData location: %w", err)
		}
	}
	return nil
}

// VerifyWindowsMigrationImage admits only the protected installer or recovery
// image under Program Files before registering the one-shot LocalSystem worker.
func VerifyWindowsMigrationImage(path string) error {
	base := strings.ToLower(filepath.Base(path))
	if base != "soha-app-service.exe" && base != "recovery-service.exe" {
		return errors.New("migration worker requires a protected Soha service image under Program Files")
	}
	if err := VerifyWindowsProtectedInstallPath(path); err != nil {
		return fmt.Errorf("reject unprotected migration worker: %w", err)
	}
	return nil
}

// VerifyWindowsProtectedInstallPath checks the path and its parent directories
// back to Program Files for trusted ownership, write ACLs, and reparse points.
func VerifyWindowsProtectedInstallPath(path string) error {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return err
	}
	path = filepath.Clean(path)
	if !strings.HasPrefix(strings.ToLower(path), strings.ToLower(programFiles)+string(filepath.Separator)) {
		return errors.New("installation path must be under Program Files")
	}
	installer, _, _, err := windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
	if err != nil {
		return err
	}
	for candidate := path; ; candidate = filepath.Dir(candidate) {
		if err := verifyEAPExecutablePath(candidate, installer); err != nil {
			return err
		}
		if strings.EqualFold(candidate, programFiles) {
			return nil
		}
	}
}
