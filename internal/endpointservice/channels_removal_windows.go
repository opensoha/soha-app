//go:build windows

package endpointservice

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Upgrades and uninstall cannot silently abandon persisted native controls.
func (maintenance WindowsEndpointMaintenance) CheckNativeChannelRemoval() error {
	if !systemIsLocalSystem() {
		return errors.New("native channel maintenance requires LocalSystem")
	}
	marker, err := nativeChannelMarkerPath()
	if err != nil {
		return err
	}
	owner, err := loadNativeChannelOwner(marker)
	hasOwner := err == nil
	if !hasOwner && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	configs := maintenance.configs()
	matched := false
	for _, config := range configs {
		owned := hasOwner && owner.Identity == channelIdentity(config) && strings.EqualFold(owner.StateDirectory, config.StateDirectory)
		matched = matched || owned
		if err := checkNativeChannelFiles(config, owned && owner.Accepted); err != nil {
			return err
		}
	}
	if hasOwner && !matched {
		return errors.New("service configuration does not match native channel ownership; restore the protected configuration before removal")
	}
	return nil
}

func checkNativeChannelFiles(config Config, floorAccepted bool) error {
	for _, file := range []string{"channel-floor.json", "channel-printers.json"} {
		raw, err := readWindowsProtectedFile(filepath.Join(config.StateDirectory, file), 256<<10)
		if errors.Is(err, os.ErrNotExist) {
			if file == "channel-floor.json" && floorAccepted {
				return errors.New("accepted native channel floor is missing; restore protected state before removal")
			}
			continue
		}
		if err != nil {
			return err
		}
		plain, err := unprotectSecret(raw, channelStateDescription)
		if err != nil {
			return err
		}
		if file == "channel-floor.json" {
			var floor channelFloor
			err = decodeStrict(plain, &floor)
			clear(plain)
			if err != nil {
				return err
			}
			if floor.Identity != channelIdentity(config) || floor.Revision < 1 {
				return errors.New("invalid native floor; keep service for repair")
			}
			if floor.Controls.USB || floor.Controls.Print || floor.Controls.Clipboard {
				return errors.New("publish release of native channels and confirm cleanup before upgrade or uninstall")
			}
		} else {
			var journal channelJournal
			err = decodeStrict(plain, &journal)
			clear(plain)
			if err != nil {
				return err
			}
			if journal.Version != 1 || journal.Identity != channelIdentity(config) || journal.Printers == nil {
				return errors.New("invalid native printer journal; keep service for repair")
			}
			if len(journal.Printers) > 0 {
				return errors.New("native printer restoration is pending; keep the service and its journal")
			}
		}
	}
	return nil
}

func nativeChannelMarkerPath() (string, error) {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "OpenSoha", "Soha", "native-channel-ownership", "registration.dpapi"), nil
}

type nativeChannelOwner struct {
	Version        int    `json:"version"`
	Identity       string `json:"identity"`
	StateDirectory string `json:"stateDirectory"`
	Accepted       bool   `json:"accepted"`
}

func loadNativeChannelOwner(marker string) (nativeChannelOwner, error) {
	var owner nativeChannelOwner
	raw, err := readWindowsProtectedFile(marker, 32768)
	if err != nil {
		return owner, err
	}
	plain, err := unprotectSecret(raw, channelStateDescription)
	if err != nil {
		return owner, err
	}
	defer clear(plain)
	var stored struct {
		Version        int    `json:"version"`
		Identity       string `json:"identity"`
		StateDirectory string `json:"stateDirectory"`
		Accepted       *bool  `json:"accepted"`
	}
	if err := decodeStrict(plain, &stored); err != nil {
		return owner, err
	}
	if stored.Version != 1 || stored.Accepted == nil || stored.Identity == "" || !filepath.IsAbs(stored.StateDirectory) {
		return owner, errors.New("native channel ownership is incomplete; restore protected state")
	}
	owner = nativeChannelOwner{Version: stored.Version, Identity: stored.Identity, StateDirectory: stored.StateDirectory, Accepted: *stored.Accepted}
	return owner, nil
}
func registerNativeChannelOwner(config Config) error {
	marker, err := nativeChannelMarkerPath()
	if err != nil {
		return err
	}
	old, err := loadNativeChannelOwner(marker)
	if err == nil {
		if old.Identity != channelIdentity(config) || old.StateDirectory != config.StateDirectory {
			return errors.New("native channel owner changed; preserve the prior configuration and state")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, _ := json.Marshal(nativeChannelOwner{Version: 1, Identity: channelIdentity(config), StateDirectory: config.StateDirectory})
	return saveProtectedState(marker, data, channelStateDescription)
}
