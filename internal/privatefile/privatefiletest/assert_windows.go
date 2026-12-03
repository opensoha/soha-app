//go:build windows

package privatefiletest

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AssertOwnerOnly verifies that the file is owned by the current user and its
// protected DACL grants access only to that user.
func AssertOwnerOnly(t testing.TB, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		t.Fatalf("read current user SID: %v", err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read private file security descriptor: %v", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		t.Fatalf("private file %s owner = %v, want current user %s", path, owner, user.User.Sid)
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("private file %s does not have a protected DACL: control=%#x err=%v", path, control, err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		t.Fatalf("private file %s DACL is not owner-only: acl=%v err=%v", path, acl, err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		t.Fatalf("read private file DACL entry: %v", err)
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
		t.Fatalf("private file %s DACL entry is not an effective allow entry: type=%d flags=%#x", path, ace.Header.AceType, ace.Header.AceFlags)
	}
	trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !trustee.Equals(user.User.Sid) {
		t.Fatalf("private file %s DACL grants another principal: %s", path, trustee)
	}
	const fileAccess = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.DELETE
	if uint32(ace.Mask)&fileAccess != fileAccess {
		t.Fatalf("private file %s DACL grants only %#x to the owner", path, ace.Mask)
	}
}
