//go:build darwin && cgo

package endpointservice

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
int soha_verify_ui_code(int pid, const char *path, const char *requirement);
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

func parseDarwinCodeRequirement(identity string) (string, error) {
	if strings.HasPrefix(identity, "cdhash:") {
		hash := strings.TrimPrefix(identity, "cdhash:")
		if len(hash) != 20*2 && len(hash) != 32*2 {
			return "", errors.New("macOS code identity must contain a 40 or 64 character CodeDirectory hash")
		}
		for i := 0; i < len(hash); i++ {
			if !((hash[i] >= '0' && hash[i] <= '9') || (hash[i] >= 'a' && hash[i] <= 'f')) {
				return "", errors.New("macOS CodeDirectory hash must be lowercase hexadecimal")
			}
		}
		return `cdhash H"` + hash + `"`, nil
	}
	if strings.HasPrefix(identity, "team:") {
		value := strings.TrimPrefix(identity, "team:")
		slash := strings.IndexByte(value, '/')
		if slash != 10 || len(value) <= slash+1 {
			return "", errors.New("macOS publisher identity must contain a 10 character team ID and bundle identifier")
		}
		team, bundle := value[:slash], value[slash+1:]
		for i := 0; i < len(team); i++ {
			if !((team[i] >= 'A' && team[i] <= 'Z') || (team[i] >= '0' && team[i] <= '9')) {
				return "", errors.New("macOS team ID must contain only uppercase letters and digits")
			}
		}
		for i := 0; i < len(bundle); i++ {
			if !((bundle[i] >= 'A' && bundle[i] <= 'Z') || (bundle[i] >= 'a' && bundle[i] <= 'z') || (bundle[i] >= '0' && bundle[i] <= '9') || bundle[i] == '-' || bundle[i] == '.') {
				return "", errors.New("macOS bundle identifier contains an unsupported character")
			}
		}
		return `anchor apple generic and identifier "` + bundle + `" and certificate leaf[subject.OU] = "` + team + `"`, nil
	}
	return "", errors.New("macOS code identity must use cdhash:<hash> or team:<team-id>/<bundle-id>")
}

func NewUIProcessPresence(config Config) (*UIProcessPresence, error) {
	if config.UIExecutable == "" && config.UICodeIdentity == "" {
		return nil, nil
	}
	requirement, err := parseDarwinCodeRequirement(config.UICodeIdentity)
	if err != nil || config.AllowedUserUID == nil {
		return nil, errors.New("macOS UI presence requires a valid code identity and desktop UID")
	}
	if err := verifyDarwinUICode(0, config.UIExecutable, requirement); err != nil {
		return nil, err
	}
	return &UIProcessPresence{verify: func(connection net.Conn) error {
		peer, ok := connection.(*net.UnixConn)
		if !ok {
			return errors.New("UI presence requires a native Unix socket")
		}
		uid, err := darwinPeerUID(peer)
		if err != nil || uid != *config.AllowedUserUID {
			return errors.New("UI process does not match the enrolled desktop user")
		}
		raw, err := peer.SyscallConn()
		if err != nil {
			return err
		}
		pid := 0
		var socketErr error
		if err := raw.Control(func(fd uintptr) { pid, socketErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID) }); err != nil {
			return err
		}
		if socketErr != nil || pid < 1 {
			return errors.New("UI process has no authenticated peer PID")
		}
		return verifyDarwinUICode(pid, "", requirement)
	}, verifyAdmission: func(connection net.Conn) error {
		token, err := darwinNativePeer(connection)
		if err != nil || token[0] != *config.AllowedUserUID || token[6] == 0 {
			return errors.New("UI process has no authenticated desktop session")
		}
		return darwinNativeConsole(*config.AllowedUserUID, token[6])
	}}, nil
}

func verifyDarwinUICode(pid int, path, requirement string) error {
	cPath, cRequirement := C.CString(path), C.CString(requirement)
	defer C.free(unsafe.Pointer(cPath))
	defer C.free(unsafe.Pointer(cRequirement))
	if status := C.soha_verify_ui_code(C.int(pid), cPath, cRequirement); status != 0 {
		return fmt.Errorf("UI code does not match the administrator-pinned code identity (OSStatus %d)", int(status))
	}
	return nil
}
