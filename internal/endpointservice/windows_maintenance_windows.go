//go:build windows

package endpointservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	WindowsMaintenanceBootstrap    = "bootstrap"
	WindowsMaintenanceManual       = "manual"
	WindowsMaintenancePending      = "pending"
	WindowsMaintenanceActive       = "active"
	WindowsMaintenanceRecovery     = "recovery"
	windowsRuntimeOwnershipFile    = "runtime-ownership.dpapi"
	windowsRuntimeOwnershipPurpose = "OpenSoha Windows managed runtime ownership"
)

var windowsReleaseDirectory = regexp.MustCompile(`^release-[0-9]+$`)
var windowsRuntimeDirectory = regexp.MustCompile(`^runtime-[a-f0-9]{64}$`)

// The signed sibling App from the currently registered service is the only
// admissible peer. Rebinding can only follow the NSIS/MSI release directories.
func sameWindowsPackageLineage(previous, current, versions string) bool {
	if !filepath.IsAbs(previous) || filepath.Clean(previous) != previous ||
		!strings.EqualFold(filepath.Base(previous), "soha-app.exe") ||
		!strings.EqualFold(filepath.Base(current), "soha-app.exe") {
		return false
	}
	oldDirectory, newDirectory := filepath.Dir(previous), filepath.Dir(current)
	return windowsReleaseDirectory.MatchString(filepath.Base(oldDirectory)) &&
		windowsReleaseDirectory.MatchString(filepath.Base(newDirectory)) &&
		strings.EqualFold(filepath.Dir(newDirectory), versions) && strings.EqualFold(filepath.Dir(oldDirectory), versions)
}

func windowsEnrollmentStore(publisherSHA256, serviceImage string) (*windowsOnboardingStore, error) {
	current, err := WindowsInstalledServiceImage()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(current, serviceImage) {
		return nil, errors.New("endpoint onboarding requires the registered Windows service image")
	}
	store, err := windowsProtectedEnrollmentStore(publisherSHA256, current)
	if err != nil {
		return nil, err
	}
	if err := verifyWindowsPublishedImage(current, store.publisher); err != nil {
		return nil, err
	}
	if err := verifyWindowsPublishedImage(store.executable, store.publisher); err != nil {
		return nil, err
	}
	return store, nil
}

// Maintenance reads a LocalSystem record for an already installed package.
// It admits no peer and must work when Authenticode revocation servers are
// unreachable. The runtime separately verifies the publisher before binding.
func windowsProtectedEnrollmentStore(publisherSHA256, serviceImage string) (*windowsOnboardingStore, error) {
	if !systemIsLocalSystem() {
		return nil, errors.New("protected Windows enrollment requires LocalSystem")
	}
	publisher := "publisher:" + publisherSHA256
	if !validWindowsUICodeIdentity(publisher) || strings.ToLower(publisherSHA256) != publisherSHA256 {
		return nil, errors.New("endpoint onboarding requires a pinned Windows publisher")
	}
	if err := VerifyWindowsMigrationImage(serviceImage); err != nil {
		return nil, err
	}
	app := filepath.Join(filepath.Dir(serviceImage), "soha-app.exe")
	if err := VerifyWindowsProtectedInstallPath(app); err != nil {
		return nil, err
	}
	directory, err := windowsOnboardingDirectory()
	if err != nil {
		return nil, err
	}
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return nil, err
	}
	versions := filepath.Join(programFiles, "OpenSoha", "Soha", "versions")
	return &windowsOnboardingStore{path: filepath.Join(directory, "credentials.dpapi"), executable: app, publisher: publisher, versions: versions}, nil
}

func WindowsInstalledServiceImage() (string, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService("SohaNetworkService")
	if err != nil {
		return "", err
	}
	defer func() { _ = service.Close() }()
	config, err := service.Config()
	if err != nil {
		return "", err
	}
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(args) != 1 || !filepath.IsAbs(args[0]) || filepath.Clean(args[0]) != args[0] ||
		!strings.EqualFold(filepath.Base(args[0]), "soha-app-service.exe") ||
		config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		!strings.EqualFold(config.DisplayName, "Soha Network Service") ||
		(!strings.EqualFold(config.ServiceStartName, "LocalSystem") && !strings.EqualFold(config.ServiceStartName, `NT AUTHORITY\SYSTEM`)) {
		return "", errors.New("invalid LocalSystem registration for Soha Network Service")
	}
	if config.BinaryPathName != args[0] && config.BinaryPathName != windows.EscapeArg(args[0]) {
		return "", errors.New("unexpected quoting of the Soha Network Service image")
	}
	return args[0], nil
}

type windowsRuntimeOwnership struct {
	Version   int
	Publisher string
	Binding   OnboardingBinding
	SID       string
	RuntimeID string
	URL       string
}

func (owner windowsRuntimeOwnership) config(root string) (Config, error) {
	if owner.Version != 1 || !owner.Binding.valid() || !validSID(owner.SID) || !identifierPattern.MatchString(owner.RuntimeID) {
		return Config{}, errors.New("invalid protected Windows runtime ownership")
	}
	if _, err := runtimeOrigin(owner.URL); err != nil {
		return Config{}, err
	}
	return Config{ControlURL: owner.URL, RuntimeID: owner.RuntimeID, DeviceID: owner.Binding.DeviceID,
		AllowedUserSID: owner.SID, StateDirectory: onboardingRuntimeStatePath(root, owner.RuntimeID)}, nil
}

func managedRuntimeOwnership(publisher string, state endpointOnboardingState) windowsRuntimeOwnership {
	return windowsRuntimeOwnership{Version: 1, Publisher: publisher, Binding: state.Binding, SID: state.WindowsSID,
		RuntimeID: state.RuntimeID, URL: state.Attempt.Bundle.Control.URL}
}

func rememberWindowsManagedRuntime(root string, owner windowsRuntimeOwnership) error {
	config, err := owner.config(root)
	if err != nil {
		return err
	}
	if err := ensureWindowsStateDirectory(config.StateDirectory); err != nil {
		return err
	}
	path := filepath.Join(config.StateDirectory, windowsRuntimeOwnershipFile)
	old, err := readWindowsRuntimeOwnership(path, owner.Publisher)
	if err == nil {
		if old.SID != owner.SID || old.RuntimeID != owner.RuntimeID || !sameOnboardingOwner(old.Binding, owner.Binding) {
			return errors.New("the Windows runtime ownership changed; preserve the protected record")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, err := json.Marshal(owner)
	if err != nil {
		return err
	}
	sealed, err := protectSecret(raw, windowsRuntimeOwnershipPurpose)
	if err != nil {
		return err
	}
	return writeWindowsProtectedFile(path, sealed, false)
}

func readWindowsRuntimeOwnership(path, publisher string) (windowsRuntimeOwnership, error) {
	var owner windowsRuntimeOwnership
	raw, err := readWindowsProtectedFile(path, 16<<10)
	if err != nil {
		return owner, err
	}
	plain, err := unprotectSecret(raw, windowsRuntimeOwnershipPurpose)
	if err != nil {
		return owner, err
	}
	defer clear(plain)
	if err := decodeStrict(plain, &owner); err != nil || owner.Publisher != publisher {
		return windowsRuntimeOwnership{}, errors.New("the Windows runtime ownership publisher or record is invalid")
	}
	return owner, nil
}

type WindowsEndpointMaintenance struct {
	Mode         string
	Config       *Config
	root         string
	state        endpointOnboardingState
	owned        []Config
	emptyRuntime []string
}

func ResolveWindowsEndpointMaintenance(configPath, publisherSHA256 string) (WindowsEndpointMaintenance, error) {
	var result WindowsEndpointMaintenance
	if !systemIsLocalSystem() {
		return result, errors.New("endpoint maintenance requires LocalSystem")
	}
	if _, err := os.Lstat(configPath); err == nil {
		if err := VerifyWindowsServiceConfig(configPath); err != nil {
			return result, err
		}
		config, err := LoadConfig(configPath)
		if err != nil {
			return result, err
		}
		result.Mode, result.Config = WindowsMaintenanceManual, &config
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	}

	root, err := windowsOnboardingDirectory()
	if err != nil {
		return result, err
	}
	if err := requireWindowsStateACL(root, true); errors.Is(err, os.ErrNotExist) {
		if result.Mode == "" {
			result.Mode = WindowsMaintenanceBootstrap
		}
		return result, nil
	} else if err != nil {
		return result, err
	}
	manual := result.Mode == WindowsMaintenanceManual
	if !manual {
		result.Mode = WindowsMaintenancePending
	}
	result.root = root
	entries, err := os.ReadDir(root)
	if err != nil {
		return result, err
	}
	if len(entries) == 0 {
		return result, nil
	}
	current, err := WindowsInstalledServiceImage()
	if err != nil {
		return result, err
	}
	store, err := windowsProtectedEnrollmentStore(publisherSHA256, current)
	if err != nil {
		return result, err
	}
	state, err := store.loadProtectedRecord()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	result.state = state
	if state.Active && !manual {
		if state.Attempt.Bundle == nil {
			return result, errors.New("active Windows enrollment is missing its protected certificate bundle")
		}
		now := time.Now()
		result.Mode = WindowsMaintenanceActive
		if state.RemoteStatus != "enrolled" || credentialRecoveryRequired(state.Attempt.Bundle, now) ||
			state.Attempt.Bundle.verify(state.Attempt.Keys, state.RuntimeID, now) != nil {
			result.Mode = WindowsMaintenanceRecovery
		}
	}
	var managedConfig *Config
	if state.Attempt.Bundle != nil {
		config, err := managedRuntimeOwnership(store.publisher, state).config(root)
		if err != nil {
			return result, err
		}
		managedConfig = &config
		if !manual {
			result.Config = managedConfig
		} else if strings.EqualFold(result.Config.StateDirectory, config.StateDirectory) {
			return result, errors.New("manual configuration overlaps protected managed endpoint state")
		}
	}
	managedFound := false
	for _, entry := range entries {
		if !windowsRuntimeDirectory.MatchString(entry.Name()) {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		owner, err := readWindowsRuntimeOwnership(filepath.Join(dir, windowsRuntimeOwnershipFile), store.publisher)
		if errors.Is(err, os.ErrNotExist) {
			if err := requireWindowsStateACL(dir, true); err != nil {
				return result, err
			}
			if managedConfig != nil && strings.EqualFold(dir, managedConfig.StateDirectory) {
				// Original protected records predate the runtime ownership sidecar.
				result.owned = append(result.owned, *managedConfig)
				managedFound = true
				continue
			}
			files, readErr := os.ReadDir(dir)
			if readErr == nil && len(files) == 0 {
				// Retry after interruption between deleting the sidecar and its directory.
				result.emptyRuntime = append(result.emptyRuntime, dir)
				continue
			}
		}
		if err != nil {
			return result, fmt.Errorf("read protected Windows runtime ownership: %w", err)
		}
		config, err := owner.config(root)
		if err != nil || !strings.EqualFold(dir, config.StateDirectory) {
			return result, errors.New("the Windows runtime directory does not match its protected ownership")
		}
		if manual && strings.EqualFold(result.Config.StateDirectory, dir) {
			return result, errors.New("manual configuration overlaps a managed runtime directory")
		}
		if managedConfig != nil && strings.EqualFold(dir, managedConfig.StateDirectory) {
			if config.RuntimeID != managedConfig.RuntimeID || config.DeviceID != managedConfig.DeviceID ||
				config.AllowedUserSID != managedConfig.AllowedUserSID || !sameOnboardingOwner(owner.Binding, state.Binding) {
				return result, errors.New("the Windows runtime and enrollment ownership disagree")
			}
			managedFound = true
		}
		result.owned = append(result.owned, config)
	}
	if managedConfig != nil && !managedFound {
		result.owned = append(result.owned, *managedConfig)
	}
	return result, nil
}
