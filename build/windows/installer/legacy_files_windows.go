//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const legacyFiles = "legacy-files.json"
const legacyUninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenSohaSoha`

var flatFiles = []string{appFile, serviceFile}

func verifyCustomLegacyImage(service string) error {
	directory := filepath.Dir(service)
	root, err := localDriveRoot(directory)
	if err != nil {
		return err
	}
	for parent := directory; !strings.EqualFold(parent, root); parent = filepath.Dir(parent) {
		if err := verifyPath(parent, false); err != nil {
			return err
		}
	}
	// Windows permits adding unrelated directories at some volume roots. The
	// ACL of every existing child is checked independently above.
	if err := verifyPathAccess(root, installationWriteAccess&^(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA), false); err != nil {
		return err
	}
	app := filepath.Join(directory, appFile)
	uninstaller := filepath.Join(directory, "uninstall.exe")
	for _, file := range []string{service, app, uninstaller} {
		if err := verifyPath(file, false); err != nil {
			return err
		}
		if err := verifyRegularFile(file, maxInstallFileSize); err != nil {
			return err
		}
	}
	return verifyLegacyRegistry(app, uninstaller)
}

func localDriveRoot(directory string) (string, error) {
	volume := filepath.VolumeName(directory)
	if len(volume) != 2 || volume[1] != ':' || strings.Contains(directory[len(volume):], ":") {
		return "", errors.New("legacy installation must be on a local drive")
	}
	root := volume + string(filepath.Separator)
	if strings.EqualFold(directory, root) {
		return "", errors.New("legacy installation needs its own protected directory")
	}
	rootName, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "", err
	}
	name, err := windows.UTF16PtrFromString(volume)
	if err != nil {
		return "", err
	}
	var device [4096]uint16
	count, err := windows.QueryDosDevice(name, &device[0], uint32(len(device)))
	if err != nil || windows.GetDriveType(rootName) != windows.DRIVE_FIXED ||
		!strings.HasPrefix(strings.ToLower(windows.UTF16ToString(device[:count])), `\device\harddiskvolume`) {
		return "", errors.New("legacy installation must be on a real fixed local drive")
	}
	return root, nil
}

func verifyLegacyRegistry(app, uninstaller string) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, legacyUninstallKey, registry.READ|registry.WOW64_64KEY)
	if err != nil {
		return fmt.Errorf("read legacy machine installation registration: %w", err)
	}
	defer func() { _ = key.Close() }()
	descriptor, err := windows.GetSecurityInfo(windows.Handle(key), windows.SE_REGISTRY_KEY, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	writes := uint32(windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.KEY_SET_VALUE | windows.KEY_CREATE_SUB_KEY | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER)
	if err := verifyAccess(descriptor, writes, false, legacyUninstallKey); err != nil {
		return err
	}
	read := func(name string) string {
		value, kind, err := key.GetStringValue(name)
		if err != nil || kind != registry.SZ {
			return ""
		}
		return value
	}
	if !legacyRegistryMatches(app, uninstaller, read) {
		return errors.New("existing service does not match the legacy machine installer registration")
	}
	return nil
}

func (i installation) rememberLegacyFiles(previous *previousService) error {
	if previous == nil {
		return nil
	}
	path, err := imagePath(previous.Config.BinaryPathName)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Dir(path), i.root) {
		return nil
	}
	hashes := make(map[string]string, len(flatFiles))
	for _, name := range flatFiles {
		path := filepath.Join(i.root, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := verifyPath(path, false); err != nil {
			return err
		}
		hash, err := fileDigest(path)
		if err != nil {
			return err
		}
		hashes[name] = hash
	}
	raw, err := json.Marshal(hashes)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(i.private, legacyFiles), strings.NewReader(string(raw)))
}

func (i installation) removeLegacyFiles() error {
	marker := filepath.Join(i.private, legacyFiles)
	file, err := os.Open(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var hashes map[string]string
	err = json.NewDecoder(io.LimitReader(file, 4096)).Decode(&hashes)
	_ = file.Close()
	if err != nil {
		return err
	}
	for _, name := range flatFiles {
		hash, ok := hashes[name]
		if !ok {
			continue
		}
		path := filepath.Join(i.root, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := verifyPath(path, false); err != nil {
			return err
		}
		if err := requireFileDigest(path, hash); err != nil {
			return fmt.Errorf("retain unverified legacy file: %w", err)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return os.Remove(marker)
}
