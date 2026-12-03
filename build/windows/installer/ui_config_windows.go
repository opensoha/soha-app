//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensoha/soha-app/internal/authenticode"
	"github.com/opensoha/soha-app/internal/endpointservice"
	"golang.org/x/sys/windows"
)

func (i installation) prepareUIConfig(previous *previousService, candidate string) (*uiConfigChange, error) {
	path, err := upgradeConfigPath()
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	raw, err := readUpgradeConfig(path)
	if err != nil {
		return nil, err
	}
	var config endpointservice.Config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil || !json.Valid(raw) {
		return nil, errors.New("invalid endpoint service configuration before upgrade")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config.UIExecutable == "" {
		return nil, nil
	}
	if _, err := endpointservice.NewUIProcessPresence(config); err != nil {
		return nil, fmt.Errorf("verify current App pin: %w", err)
	}
	nextApp := filepath.Join(candidate, appFile)
	oldApp, err := previousPinnedApp(previous, config)
	if err != nil || oldApp == "" {
		return nil, err
	}
	if err := verifyPath(oldApp, false); err != nil {
		return nil, err
	}
	if err := verifyUpgradeSigner(oldApp, nextApp, filepath.Join(candidate, serviceFile)); err != nil {
		return nil, err
	}
	nextPin := config.UICodeIdentity
	if strings.HasPrefix(nextPin, "sha256:") {
		hash, err := fileDigest(nextApp)
		if err != nil {
			return nil, err
		}
		nextPin = "sha256:" + hash
	}
	config.UIExecutable, config.UICodeIdentity = nextApp, nextPin
	if _, err := endpointservice.NewUIProcessPresence(config); err != nil {
		return nil, fmt.Errorf("verify packaged App pin: %w", err)
	}
	next, err := replaceConfigPin(raw, nextApp, nextPin)
	if err != nil {
		return nil, err
	}
	// Check that the original ACL can be preserved before touching a
	// running service. The current configuration remains in place.
	probe, err := prepareConfigReplacement(path, nil)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(probe); err != nil {
		return nil, err
	}
	for _, backup := range []struct {
		name string
		raw  []byte
	}{{beforeUIConfig, raw}, {afterUIConfig, next}} {
		if err := writeAtomic(filepath.Join(i.private, backup.name), bytes.NewReader(backup.raw)); err != nil {
			return nil, err
		}
	}
	return &uiConfigChange{Before: configDigest(raw), After: configDigest(next)}, nil
}

func verifyUpgradeSigner(previousApp, newApp, newService string) error {
	previous, err := authenticode.Signer(previousApp)
	if err != nil {
		return fmt.Errorf("verify publisher of the previously pinned App: %w", err)
	}
	for _, path := range []string{newApp, newService} {
		candidate, err := authenticode.Signer(path)
		if err != nil {
			return fmt.Errorf("verify publisher of %s: %w", filepath.Base(path), err)
		}
		if previous != candidate {
			return fmt.Errorf("%s has a different signing identity from the previously pinned App", filepath.Base(path))
		}
	}
	return nil
}

func previousPinnedApp(previous *previousService, config endpointservice.Config) (string, error) {
	if previous != nil {
		oldService, err := imagePath(previous.Config.BinaryPathName)
		if err != nil {
			return "", err
		}
		oldApp := filepath.Join(filepath.Dir(oldService), appFile)
		if strings.EqualFold(filepath.Clean(config.UIExecutable), oldApp) {
			return oldApp, nil
		}
	}
	if config.StrictAdmissionUILease {
		return "", errors.New("strict admission App pin does not identify the previous installation")
	}
	return "", nil
}

func upgradeConfigPath() (string, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	return filepath.Join(programData, "OpenSoha", "Soha", "service.json"), nil
}

func readUpgradeConfig(path string) ([]byte, error) {
	if err := endpointservice.VerifyWindowsServiceConfig(path); err != nil {
		return nil, err
	}
	// The service check also validates the expected path. The installer must
	// exclude untrusted delete-child rights when atomically replacing it.
	for _, part := range []string{path, filepath.Dir(path), filepath.Dir(filepath.Dir(path))} {
		if err := verifyPath(part, false); err != nil {
			return nil, err
		}
	}
	programData := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	// ProgramData can allow ordinary users to create their own top-level
	// directories. They must not be able to replace the protected Soha tree.
	replaceRights := uint32(windows.GENERIC_ALL | fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER)
	if err := verifyPathAccess(programData, replaceRights, false); err != nil {
		return nil, err
	}
	return readConfigBytes(path)
}

func readConfigBytes(path string) ([]byte, error) {
	if err := verifyRegularFile(path, maxUIConfigSize); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxUIConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maxUIConfigSize {
		return nil, errors.New("endpoint service configuration is outside the accepted size")
	}
	return raw, nil
}

func (i installation) changeUIConfig(change *uiConfigChange, restore bool) error {
	if change == nil {
		return nil
	}
	path, err := upgradeConfigPath()
	if err != nil {
		return err
	}
	current, err := readUpgradeConfig(path)
	if err != nil {
		return err
	}
	hash := configDigest(current)
	want, backup, replace, err := configChangeTarget(*change, hash, restore)
	if err != nil || !replace {
		return err
	}
	backup = filepath.Join(i.private, backup)
	if err := verifyPath(backup, true); err != nil {
		return err
	}
	raw, err := readConfigBytes(backup)
	if err != nil {
		return err
	}
	if configDigest(raw) != want {
		return errors.New("protected App configuration recovery data changed")
	}
	replacement, err := prepareConfigReplacement(path, raw)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(replacement) }()
	latest, err := readUpgradeConfig(path)
	if err != nil {
		return err
	}
	if configDigest(latest) != hash {
		return errors.New("service configuration changed during App pin migration")
	}
	if err := moveAtomic(replacement, path, true); err != nil {
		return err
	}
	return verifyUIConfigDigest(path, want)
}

func prepareConfigReplacement(path string, raw []byte) (string, error) {
	fields := uint32(windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.SECURITY_INFORMATION(fields))
	if err != nil {
		return "", err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	group, _, err := descriptor.Group()
	if err != nil {
		return "", err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".soha-upgrade-config-")
	if err != nil {
		return "", err
	}
	name := file.Name()
	// Reapply the existing ACL before writing the first byte, preserving
	// effective rights on the same-volume replacement.
	err = windows.SetNamedSecurityInfo(name, windows.SE_FILE_OBJECT,
		windows.SECURITY_INFORMATION(fields)|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, group, acl, nil)
	if err == nil {
		_, err = file.Write(raw)
	}
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func verifyCommittedUIConfig(change *uiConfigChange) error {
	if change == nil {
		return nil
	}
	path, err := upgradeConfigPath()
	if err != nil {
		return err
	}
	return verifyUIConfigDigest(path, change.After)
}

func uiConfigNeedsRestore(change uiConfigChange) (bool, error) {
	path, err := upgradeConfigPath()
	if err != nil {
		return false, err
	}
	raw, err := readUpgradeConfig(path)
	if err != nil {
		return false, err
	}
	_, _, needsRestore, err := configChangeTarget(change, configDigest(raw), true)
	return needsRestore, err
}

func verifyUIConfigDigest(path, expected string) error {
	raw, err := readUpgradeConfig(path)
	if err != nil {
		return err
	}
	if configDigest(raw) != expected {
		return errors.New("unexpected readback of the migrated App pin configuration")
	}
	return nil
}

func (i installation) removeUIConfigBackups() {
	for _, name := range []string{beforeUIConfig, afterUIConfig} {
		_ = os.Remove(filepath.Join(i.private, name))
	}
}
