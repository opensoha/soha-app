//go:build darwin && cgo

package endpointservice

/*
#include <stdlib.h>
int ni_code(const unsigned int *, const char *, const char *);
*/
import "C"

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"
)

const darwinManagedBundle = "/Applications/soha-app.app"

func NewDarwinOnboardingService(directory, version, allocator string, uid uint32) (*OnboardingService, error) {
	helper := filepath.Join(darwinManagedBundle, "Contents", "Library", "Helpers", "soha-app-service")
	running, err := os.Executable()
	if err != nil || running != helper {
		return nil, errors.New("managed service requires the installed macOS bundle")
	}
	resolved, err := filepath.EvalSymlinks(helper)
	if err != nil || resolved != helper {
		return nil, errors.New("managed service bundle cannot be symlinked")
	}
	result, err := exec.Command("/usr/bin/codesign", "-dv", "--verbose=4", helper).CombinedOutput()
	if err != nil {
		return nil, errors.New("managed service signing identity is unavailable")
	}
	var team string
	for _, line := range strings.Split(string(result), "\n") {
		if value, ok := strings.CutPrefix(line, "TeamIdentifier="); ok {
			team = value
			break
		}
	}
	identity := "team:" + team + "/com.opensoha.app"
	requirement, err := parseDarwinCodeRequirement(identity)
	if err != nil || verifyDarwinUICode(0, darwinManagedBundle, requirement) != nil {
		return nil, errors.New("managed service requires a matching Developer ID signed App")
	}
	executable := filepath.Join(darwinManagedBundle, "Contents", "MacOS", "soha-app")
	return newUnixOnboardingService(directory, executable, identity, version, allocator, uid,
		func(connection net.Conn, uid uint32, executable string) (onboardingPeer, error) {
			token, err := darwinNativePeer(connection)
			if err != nil || token[0] != uid || token[1] != uid || token[3] != uid || token[5] == 0 || token[6] == 0 || token[7] == 0 ||
				darwinNativeConsole(uid, token[6]) != nil || !verifyDarwinOnboardingCode(token, requirement) {
				return onboardingPeer{}, errors.New("endpoint onboarding requires the signed App in the selected console session")
			}
			after, err := darwinNativePeer(connection)
			if err != nil || after != token {
				return onboardingPeer{}, errors.New("endpoint onboarding peer changed during verification")
			}
			return onboardingPeer{uid: uid, executable: executable}, nil
		})
}

func verifyDarwinOnboardingCode(token [8]uint32, requirement string) bool {
	signingRequirement, bundle := C.CString(requirement), C.CString(darwinManagedBundle)
	defer C.free(unsafe.Pointer(signingRequirement))
	defer C.free(unsafe.Pointer(bundle))
	return C.ni_code((*C.uint)(unsafe.Pointer(&token[0])), signingRequirement, bundle) == 0
}
