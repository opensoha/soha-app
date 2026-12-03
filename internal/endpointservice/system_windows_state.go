//go:build windows

package endpointservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func ensureWindowsStateDirectory(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		if err := secureStateDirectory(path); err != nil {
			return err
		}
	}
	return requireWindowsStateACL(path, true)
}

func requireWindowsStateACL(path string, directory bool) error {
	for component := path; ; component = filepath.Dir(component) {
		wide, err := windows.UTF16PtrFromString(component)
		if err != nil {
			return err
		}
		attributes, err := windows.GetFileAttributes(wide)
		if err != nil {
			return &os.PathError{Op: "check protected state path", Path: component, Err: err}
		}
		if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("the Windows state path contains a reparse point")
		}
		if component == path && (attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
			return errors.New("the Windows state path has an unexpected file type")
		}
		if filepath.Dir(component) == component {
			break
		}
	}
	descriptor, err := windows.GetNamedSecurityInfo(
		path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || (!owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return errors.New("the Windows state owner is not LocalSystem or Administrators")
	}
	if directory {
		control, _, err := descriptor.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			return errors.New("the Windows state directory DACL is not protected from inheritance")
		}
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil {
		return errors.New("the Windows state DACL is unavailable")
	}
	var allowedSystem, allowedAdmin bool
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var entry *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &entry); err != nil {
			return err
		}
		if entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("the Windows state DACL contains an unsupported ACE")
		}
		sid := (*windows.SID)(unsafe.Pointer(&entry.SidStart))
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			allowedSystem = allowedSystem || entry.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			allowedAdmin = allowedAdmin || entry.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0
		default:
			return errors.New("the Windows state DACL grants access outside LocalSystem and Administrators")
		}
	}
	if !allowedSystem || !allowedAdmin {
		return errors.New("the Windows state DACL is missing a required trustee")
	}
	return nil
}

func readWindowsProtectedFile(path string, limit int64) ([]byte, error) {
	if err := requireWindowsStateACL(filepath.Dir(path), true); err != nil {
		return nil, err
	}
	if err := requireWindowsStateACL(path, false); err != nil {
		return nil, err
	}
	return readFileBounded(path, limit, false)
}

func readWindowsState(path string, value any) error {
	data, err := readWindowsProtectedFile(path, 1<<20)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("decode protected Windows state: %w", err)
	}
	return nil
}

func writeWindowsState(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeWindowsProtectedFile(path, data, true)
}

func writeWindowsProtectedFile(path string, data []byte, overwrite bool) error {
	if err := requireWindowsStateACL(filepath.Dir(path), true); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".soha-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := secureSecretFile(tmp, nil); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := requireWindowsStateACL(tmp, false); err != nil {
		return errors.Join(err, file.Close())
	}
	if _, err := file.Write(data); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if overwrite {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	return windows.MoveFileEx(from, to, flags)
}
