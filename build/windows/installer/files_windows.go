//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const fileDeleteChild = 0x0040
const installationWriteAccess = uint32(windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.FILE_WRITE_DATA |
	windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
	fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER)

func ensureDirectory(path string, private bool) error {
	if err := os.Mkdir(path, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		return verifyPath(path, private)
	}
	return setDirectoryACL(path, private)
}

func setDirectoryACL(path string, private bool) error {
	sddl := "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if !private {
		sddl += "(A;OICI;0x1200a9;;;BU)"
	}
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, acl, nil)
}

func verifyPath(path string, private bool) error {
	rights := installationWriteAccess
	if private {
		rights = ^uint32(0)
	}
	return verifyPathAccess(path, rights, private)
}

func verifyPathAccess(path string, rights uint32, includeInheritOnly bool) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("installation path is a reparse point: %s", path)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return verifyAccess(descriptor, rights, includeInheritOnly, path)
}

func verifyAccess(descriptor *windows.SECURITY_DESCRIPTOR, rights uint32, includeInheritOnly bool, name string) error {
	installer, _, _, err := windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil || !trustedOwner(owner, installer) {
		return fmt.Errorf("installation object has an untrusted owner: %s", name)
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount > 128 {
		return fmt.Errorf("installation object has no bounded ACL: %s", name)
	}
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, index, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || (!includeInheritOnly && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0) {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("installation object has an unsupported ACL: %s", name)
		}
		if uint32(ace.Mask)&rights != 0 && !trustedOwner((*windows.SID)(unsafe.Pointer(&ace.SidStart)), installer) {
			return fmt.Errorf("installation object grants access outside trusted administrators: %s", name)
		}
	}
	return nil
}

func trustedOwner(sid, installer *windows.SID) bool {
	return sid != nil && sid.IsValid() && (sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.Equals(installer))
}

func checkDiskSpace(stage string) error {
	// Leave headroom for journal writes even when the final copy nearly fills
	// the filesystem, and account for the protected recovery executable.
	required := uint64(16 << 20)
	for _, file := range append([]string{helperFile, serviceFile, "payload.json"}, payloadFiles...) {
		info, err := os.Stat(filepath.Join(stage, file))
		if err != nil {
			return err
		}
		required += uint64(info.Size())
	}
	volume, err := windows.UTF16PtrFromString(stage)
	if err != nil {
		return err
	}
	var available uint64
	if err := windows.GetDiskFreeSpaceEx(volume, &available, nil, nil); err != nil {
		return err
	}
	if available < required {
		return errors.New("insufficient disk space to stage the release and its recovery files")
	}
	return nil
}

func lock(path string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fmt.Errorf("take exclusive installer lock: %w", err)
	}
	return handle, nil
}

func copyAtomic(src, destination string) error {
	file, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return writeAtomic(destination, file)
}

func writeAtomic(destination string, reader io.Reader) error {
	file, err := os.CreateTemp(filepath.Dir(destination), ".soha-tmp-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if _, err := io.Copy(file, reader); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	owner, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(file.Name(), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		return err
	}
	return moveAtomic(file.Name(), destination, true)
}

func moveAtomic(source, destination string, replace bool) error {
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, flags)
}
