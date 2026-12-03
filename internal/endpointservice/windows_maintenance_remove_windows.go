//go:build windows

package endpointservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func CallWindowsMaintenanceIPC(ctx context.Context, action string) (Status, error) {
	if action != "status" && action != "disconnect" {
		return Status{}, errors.New("unsupported maintenance IPC request")
	}
	connection, err := DialOnboardingIPC(ctx)
	if err != nil {
		return Status{}, err
	}
	defer func() { _ = connection.Close() }()
	return exchangeIPCStatus(ctx, connection, IPCRequest{Action: action})
}

func (maintenance WindowsEndpointMaintenance) configs() []Config {
	if maintenance.Config == nil {
		return maintenance.owned
	}
	for _, config := range maintenance.owned {
		if strings.EqualFold(config.StateDirectory, maintenance.Config.StateDirectory) {
			return maintenance.owned
		}
	}
	return append(maintenance.owned, *maintenance.Config)
}

func (maintenance WindowsEndpointMaintenance) CheckManagedProxyQuiescent() error {
	for _, config := range maintenance.configs() {
		lockPath := filepath.Join(config.StateDirectory, "mihomo-process", "owner.lock")
		if err := requireWindowsStateACL(lockPath, false); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		lock, err := os.OpenFile(lockPath, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		offset := windows.Overlapped{}
		handle := windows.Handle(lock.Fd())
		err = windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset)
		if err == nil {
			err = windows.UnlockFileEx(handle, 0, 1, 0, &offset)
		}
		_ = lock.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return errors.New("stop the Soha-managed proxy before continuing")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Remove runs after the installed SCM service stops. Local cleanup does not
// claim a successful Core operation for an enrollment without a removal receipt.
func (maintenance WindowsEndpointMaintenance) Remove(ctx context.Context) (localOnly bool, err error) {
	if !systemIsLocalSystem() {
		return false, errors.New("endpoint removal requires LocalSystem")
	}
	if err := requireStoppedWindowsRemovalService(); err != nil {
		return false, err
	}
	if err := maintenance.CheckNativeChannelRemoval(); err != nil {
		return false, err
	}
	if err := maintenance.CheckManagedProxyQuiescent(); err != nil {
		return false, err
	}
	configs := maintenance.configs()
	for _, config := range configs {
		if err := cleanWindowsRuntime(ctx, config); err != nil {
			return false, err
		}
	}
	marker, err := nativeChannelMarkerPath()
	if err != nil {
		return false, err
	}
	if err := removeWindowsOwnedFile(marker); err != nil {
		return false, err
	}
	// An accepted marker may require channel-floor.json on retry. Only
	// discard that readback once the marker is gone.
	for _, config := range configs {
		for _, name := range []string{"channel-floor.json", "channel-printers.json"} {
			if err := removeWindowsOwnedFile(filepath.Join(config.StateDirectory, name)); err != nil {
				return false, err
			}
		}
	}
	if maintenance.root != "" {
		for _, config := range maintenance.owned {
			if err := removeWindowsEmptyRuntimeDirectory(config.StateDirectory); err != nil {
				return false, err
			}
		}
		for _, dir := range maintenance.emptyRuntime {
			if err := removeWindowsEmptyRuntimeDirectory(dir); err != nil {
				return false, err
			}
		}
		if err := removeWindowsStateScratch(maintenance.root, Config{}, windowsProtectedStateScratch); err != nil {
			return false, err
		}
		if err := removeWindowsOwnedFile(filepath.Join(maintenance.root, "credentials.dpapi")); err != nil {
			return false, err
		}
		_ = os.Remove(maintenance.root)
	}
	return maintenance.state.hasOwner() && (maintenance.state.Submitted || maintenance.state.RequestID != ""), nil
}

func requireStoppedWindowsRemovalService() error {
	current, err := WindowsInstalledServiceImage()
	if err != nil {
		return err
	}
	image, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.EqualFold(current, image) {
		return errors.New("endpoint removal must use the registered Soha service image")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService("SohaNetworkService")
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Stopped || status.ProcessId != 0 {
		return errors.New("endpoint removal requires the Soha Network Service to be stopped")
	}
	return nil
}

func cleanWindowsRuntime(ctx context.Context, config Config) error {
	if err := requireWindowsStateACL(config.StateDirectory, true); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	interception := filepath.Join(config.StateDirectory, "native-interception", "journal")
	if err := requireWindowsStateACL(interception, false); err == nil {
		journal, err := loadNativeJournal(interception)
		if err != nil {
			return err
		}
		if journal.Pending || journal.Quiesce != nil || journal.CacheFlushPending || journal.DNSReleasePending || len(journal.Steps) != 0 {
			return errors.New("native interception restoration is pending; retain protected recovery state")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	system, err := NewWindowsSystem(config.WireGuardExecutable, config.TunnelConfigPath())
	if err != nil {
		return err
	}
	record, err := system.loadAdapterRecord()
	if err != nil {
		return err
	}
	if record.Actual != emptyWindowsGUID || record.Requested != emptyWindowsGUID {
		rows, err := windowsAdapterTable()
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.InterfaceGuid == record.Actual || row.InterfaceGuid == record.Requested {
				return errors.New("owned VPN interface still exists; retain protected network state")
			}
		}
	}
	if config.WireGuardExecutable != "" {
		if err := system.StopLegacyTunnel(ctx); err != nil {
			return err
		}
		if err := system.CommitLegacyTunnel(ctx); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(config.TunnelConfigPath()); !errors.Is(err, os.ErrNotExist) {
		return errors.New("legacy WireGuard profile still exists without verified ownership")
	}
	if err := removeWindowsEAPState(ctx, config); err != nil {
		return err
	}
	if err := removeWindowsMihomoState(filepath.Join(config.StateDirectory, "mihomo-process")); err != nil {
		return err
	}
	ownedFiles := []string{config.PrivateKeyPath(), config.MihomoAppStatePath(), config.EnrollmentMarkerPath(), interception,
		system.adapterRecordPath(), filepath.Join(config.StateDirectory, "mihomo-controller.dpapi"),
		filepath.Join(config.StateDirectory, "mihomo-projection-floor.json"), filepath.Join(config.StateDirectory, "configuration-floor.json"),
	}
	for _, path := range ownedFiles {
		if windowsOperatorSuppliedFile(config, path) {
			continue
		}
		if err := removeWindowsOwnedFile(path); err != nil {
			return err
		}
	}
	for _, directory := range []string{config.StateDirectory, filepath.Dir(interception)} {
		if err := removeWindowsStateScratch(directory, config, windowsRuntimeStateScratch); err != nil {
			return err
		}
	}
	for _, name := range []string{"eap-windows", "native-interception"} {
		_ = os.Remove(filepath.Join(config.StateDirectory, name))
	}
	return nil
}

var windowsProtectedStateScratch = regexp.MustCompile(`^\.soha-state-[0-9]+\.tmp$`)
var windowsRuntimeStateScratch = regexp.MustCompile(`^\.(soha-state-[0-9]+\.tmp|mihomo-app-[0-9]+\.dpapi|(enrollment|eap-state)-[0-9]+)$`)

func removeWindowsStateScratch(directory string, config Config, pattern *regexp.Regexp) error {
	if err := requireWindowsStateACL(directory, true); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		if pattern.MatchString(entry.Name()) && !windowsOperatorSuppliedFile(config, path) {
			if err := removeWindowsOwnedFile(path); err != nil {
				return err
			}
		}
	}
	return nil
}

func windowsOperatorSuppliedFile(config Config, path string) bool {
	for _, input := range []string{config.ControlCAFile, config.ControlCertFile, config.ControlKeyFile, config.IngestCAFile,
		config.IngestCertFile, config.IngestKeyFile, config.MihomoControllerSecretFile, config.MihomoTransportCAFile} {
		if input != "" && strings.EqualFold(filepath.Clean(input), path) {
			return true
		}
	}
	return false
}

func removeWindowsEAPState(ctx context.Context, config Config) error {
	path := filepath.Join(config.StateDirectory, eapStateFilename)
	raw, err := readWindowsProtectedFile(path, 256<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	system, err := NewWindowsEAPSystem(config.StateDirectory, config.DeviceID, config.AllowedUserSID)
	if err != nil {
		return err
	}
	admission := &AdmissionManager{path: path, system: system}
	if err := admission.loadState(raw, config.DeviceID); err != nil {
		return err
	}
	for len(admission.state.Selections) != 0 {
		if err := admission.removeSelection(ctx, 0); err != nil {
			return err
		}
	}
	for _, identity := range []*eapIdentity{admission.state.Active, admission.state.Pending} {
		if identity != nil {
			admission.queueCleanup(EAPCleanup{RequestID: identity.RequestID, Certificate: identity.Certificate})
		}
	}
	admission.state.Active, admission.state.Pending = nil, nil
	if err := admission.save(); err != nil {
		return err
	}
	if err := admission.cleanupWithRevocation(ctx, false); err != nil {
		return err
	}
	return removeWindowsOwnedFile(path)
}

var windowsMihomoLaunchDirectory = regexp.MustCompile(`^launch-[0-9]+$`)

func removeWindowsMihomoState(directory string) error {
	if err := requireWindowsStateACL(directory, true); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !windowsMihomoLaunchDirectory.MatchString(entry.Name()) {
			continue
		}
		launch := filepath.Join(directory, entry.Name())
		name, err := windows.UTF16PtrFromString(launch)
		if err != nil {
			return err
		}
		attributes, err := windows.GetFileAttributes(name)
		if err != nil || attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("mihomo launch state has an unexpected file type")
		}
		for _, name := range []string{"config.yaml", "mihomo.exe", "cache.db"} {
			if err := removeWindowsOwnedFile(filepath.Join(launch, name)); err != nil {
				return err
			}
		}
		_ = os.Remove(launch)
	}
	for _, name := range []string{"owner.lock", "stopped"} {
		if err := removeWindowsOwnedFile(filepath.Join(directory, name)); err != nil {
			return err
		}
	}
	_ = os.Remove(directory)
	return nil
}

func removeWindowsOwnedFile(path string) error {
	if err := requireWindowsStateACL(path, false); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove protected endpoint state: %w", err)
	}
	return nil
}

func removeWindowsEmptyRuntimeDirectory(directory string) error {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) == 1 && entries[0].Name() == windowsRuntimeOwnershipFile {
		if err := removeWindowsOwnedFile(filepath.Join(directory, windowsRuntimeOwnershipFile)); err != nil {
			return err
		}
		entries = nil
	}
	if len(entries) == 0 {
		if err := os.Remove(directory); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
