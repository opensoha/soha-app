//go:build linux

package endpointservice

import (
	"encoding/json"
	"errors"
	"path/filepath"
)

func LinuxBootstrapUID(path string) (uint32, bool, error) {
	var fields map[string]json.RawMessage
	if err := readUnixRecord(path, 256<<10, &fields); err != nil {
		return 0, false, err
	}
	raw, bootstrap := fields["bootstrap"]
	if !bootstrap {
		return 0, false, nil
	}
	var enabled bool
	var uid uint32
	var directory string
	if len(fields) != 3 || json.Unmarshal(raw, &enabled) != nil || !enabled ||
		json.Unmarshal(fields["allowedUserUid"], &uid) != nil || !validOnboardingPeerID("", uid) ||
		json.Unmarshal(fields["stateDirectory"], &directory) != nil || directory != LinuxStateDirectory {
		return 0, true, errors.New("the Linux bootstrap requires the protected state directory and one installer-selected UID")
	}
	return uid, true, nil
}

func NewLinuxOnboardingService(version, allocator string, uid uint32) (*OnboardingService, error) {
	executable, identity := LinuxManagedApp()
	if err := linuxEAPProtected(executable, false); err != nil {
		return nil, err
	}
	return newUnixOnboardingService(filepath.Join(LinuxStateDirectory, "managed"), executable, identity,
		version, allocator, uid, verifyLinuxOnboardingPeer)
}
