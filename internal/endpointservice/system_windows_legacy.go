//go:build windows

package endpointservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const tunnelServiceName = "WireGuardTunnel$" + endpointInterfaceName
const legacyProfileLimit = 64 << 10

var errWindowsLegacyForeign = errors.New("legacy_tunnel_foreign")

// The original profile bytes remain encrypted for LocalSystem. This record
// survives removal by the old service during shutdown and installer retries.
type windowsLegacyRecord struct {
	Registration mgr.Config
	Profile      []byte
	Adapter      windows.GUID
	WasRunning   bool
	BinaryExists bool
}

func (system *WindowsSystem) legacyRecordPath() string {
	return filepath.Join(filepath.Dir(system.configPath), "windows-legacy-tunnel.json")
}

func (system *WindowsSystem) loadLegacyRecord() (*windowsLegacyRecord, error) {
	var record windowsLegacyRecord
	err := readWindowsState(system.legacyRecordPath(), &record)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := validateLegacyRegistration(record.Registration, system.executable, system.configPath); err != nil {
		return nil, err
	}
	if len(record.Profile) == 0 || len(record.Profile) > legacyProfileLimit || !isLegacyWindowsDPAPI(record.Profile) {
		return nil, fmt.Errorf("%w: invalid saved DPAPI profile", errWindowsLegacyForeign)
	}
	return &record, nil
}

func (system *WindowsSystem) PreflightLegacyTunnel(ctx context.Context) error {
	system.lifecycle.Lock()
	defer system.lifecycle.Unlock()
	return withLegacySCM(func(_ *mgr.Mgr, service *mgr.Service) error {
		_, _, err := system.inspectLegacyTunnel(ctx, service, true, false)
		return err
	})
}

func (system *WindowsSystem) StopLegacyTunnel(ctx context.Context) error {
	system.lifecycle.Lock()
	defer system.lifecycle.Unlock()
	return system.stopLegacyTunnel(ctx)
}

func (system *WindowsSystem) stopLegacyTunnel(ctx context.Context) error {
	return withLegacySCM(func(_ *mgr.Mgr, service *mgr.Service) error {
		record, current, err := system.inspectLegacyTunnel(ctx, service, true, false)
		if err != nil || current == nil {
			return err
		}
		if record == nil {
			record = current
			if err := writeWindowsState(system.legacyRecordPath(), record); err != nil {
				return fmt.Errorf("save rollback state for old WireGuard service: %w", err)
			}
		}
		if record.Adapter == emptyWindowsGUID && current.Adapter != emptyWindowsGUID {
			return fmt.Errorf("%w: an adapter appeared after taking rollback state", errWindowsLegacyForeign)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := setLegacyStartType(service, mgr.StartDisabled); err != nil {
			return err
		}
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Stopped, svc.StopPending:
		default:
			if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return fmt.Errorf("stop legacy WireGuard service: %w", err)
			}
		}
		if err := waitLegacyService(ctx, service, svc.Stopped); err != nil {
			return err
		}
		if current.Adapter != emptyWindowsGUID {
			if err := waitWindowsAdapterGone(current.Adapter); err != nil {
				return err
			}
		}
		_, err = system.inspectFreeLegacyAlias(true)
		return err
	})
}

func (system *WindowsSystem) RestoreLegacyTunnel(ctx context.Context) error {
	system.lifecycle.Lock()
	defer system.lifecycle.Unlock()
	return withLegacySCM(func(manager *mgr.Mgr, service *mgr.Service) error {
		record, current, err := system.inspectLegacyTunnel(ctx, service, false, true)
		if err != nil || record == nil {
			return err
		}
		if err := system.restoreLegacyProfile(record); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if service == nil {
			args, err := windows.DecomposeCommandLine(record.Registration.BinaryPathName)
			if err != nil || len(args) != 3 {
				return fmt.Errorf("%w: saved service command is invalid", errWindowsLegacyForeign)
			}
			service, err = manager.CreateService(tunnelServiceName, args[0], record.Registration, args[1:]...)
			if err != nil {
				return fmt.Errorf("re-create old WireGuard registration: %w", err)
			}
			defer func() { _ = service.Close() }()
		} else {
			if err := setLegacyStartType(service, record.Registration.StartType); err != nil {
				return err
			}
		}

		binaryExists, err := legacyBinaryAvailability(system.executable)
		if err != nil {
			return err
		}
		if !binaryExists && (record.BinaryExists || record.WasRunning) {
			return errors.New("old WireGuard executable became unavailable during the upgrade")
		}
		if record.WasRunning {
			if current == nil || !current.WasRunning {
				if _, err := system.inspectFreeLegacyAlias(false); err != nil {
					return err
				}
				if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
					return fmt.Errorf("restore old WireGuard runtime: %w", err)
				}
			}
			if err := waitLegacyService(ctx, service, svc.Running); err != nil {
				return err
			}
		} else if err := waitLegacyService(ctx, service, svc.Stopped); err != nil {
			return err
		}
		// Verify the restored registration and, for a running tunnel, its
		// actual owned adapter before discarding the recovery record.
		_, restored, err := system.inspectLegacyTunnel(ctx, service, false, true)
		if err != nil {
			return err
		}
		if restored == nil || restored.Registration.StartType != record.Registration.StartType || restored.WasRunning != record.WasRunning {
			return errors.New("old WireGuard registration did not restore its previous state")
		}
		return os.Remove(system.legacyRecordPath())
	})
}

func (system *WindowsSystem) CommitLegacyTunnel(ctx context.Context) error {
	system.lifecycle.Lock()
	defer system.lifecycle.Unlock()
	var cleanup *windowsLegacyRecord
	err := withLegacySCM(func(_ *mgr.Mgr, service *mgr.Service) error {
		record, current, err := system.inspectLegacyTunnel(ctx, service, true, false)
		if err != nil || record == nil {
			return err
		}
		if current != nil {
			if current.WasRunning || current.Registration.StartType != mgr.StartDisabled ||
				current.Adapter != emptyWindowsGUID {
				return errors.New("legacy WireGuard service must be disabled and stopped before cleanup")
			}
			if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
				return fmt.Errorf("delete stopped legacy service: %w", err)
			}
		}
		cleanup = record
		return nil
	})
	if errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		if err := waitLegacyServiceDeletion(ctx); err != nil {
			return err
		}
		// Re-check the record and the adapter after an interrupted deletion.
		cleanup, _, err = system.inspectLegacyTunnel(ctx, nil, true, false)
	}
	if err != nil || cleanup == nil {
		return err
	}
	if err := waitLegacyServiceDeletion(ctx); err != nil {
		return err
	}
	if _, err := system.readLegacyProfile(cleanup); err == nil {
		if err := os.Remove(system.configPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(system.legacyRecordPath())
}

func waitLegacyServiceDeletion(ctx context.Context) error {
	ticker := time.NewTicker(wireGuardPollPeriod)
	defer ticker.Stop()
	for {
		var present bool
		err := withLegacySCM(func(_ *mgr.Mgr, service *mgr.Service) error {
			present = service != nil
			return nil
		})
		if err == nil && !present {
			return nil
		}
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for legacy SCM registration deletion: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func withLegacySCM(operation func(*mgr.Mgr, *mgr.Service) error) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows service manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(tunnelServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return operation(manager, nil)
	}
	if err != nil {
		return fmt.Errorf("open legacy WireGuard service: %w", err)
	}
	defer func() { _ = service.Close() }()
	return operation(manager, service)
}

func (system *WindowsSystem) inspectLegacyTunnel(ctx context.Context, service *mgr.Service, allowWintun, restoring bool) (*windowsLegacyRecord, *windowsLegacyRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	record, err := system.loadLegacyRecord()
	if err != nil {
		return nil, nil, err
	}
	adapter, err := system.inspectFreeLegacyAlias(allowWintun)
	if err != nil && (!errors.Is(err, errWindowsAdapterConflict) || adapter.guid == emptyWindowsGUID) {
		return nil, nil, err
	}
	if service == nil {
		if err != nil {
			return nil, nil, err
		}
		return record, nil, nil
	}

	config, err := service.Config()
	if err != nil {
		return nil, nil, err
	}
	if err := validateLegacyRegistration(config, system.executable, system.configPath); err != nil {
		return nil, nil, err
	}
	if record != nil {
		original := record.Registration
		original.StartType = config.StartType
		if !reflect.DeepEqual(original, config) || (config.StartType != record.Registration.StartType && config.StartType != mgr.StartDisabled) {
			return nil, nil, fmt.Errorf("%w: SCM registration changed after preparation", errWindowsLegacyForeign)
		}
	}
	profile, err := system.readLegacyProfile(record)
	if err != nil {
		if !restoring || record == nil || !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: protected legacy profile could not be verified: %v", errWindowsLegacyForeign, err)
		}
		profile = record.Profile
	}
	status, err := service.Query()
	if err != nil {
		return nil, nil, err
	}
	if restoring && record != nil && status.State == svc.StartPending {
		if err := waitLegacyService(ctx, service, svc.Running); err != nil {
			return nil, nil, err
		}
		return system.inspectLegacyTunnel(ctx, service, allowWintun, false)
	}
	switch status.State {
	case svc.Stopped, svc.Running:
	case svc.StopPending:
		if record == nil {
			return nil, nil, fmt.Errorf("%w: unmanaged service transition", errWindowsLegacyForeign)
		}
	default:
		return nil, nil, fmt.Errorf("%w: legacy service has an unexpected SCM state", errWindowsLegacyForeign)
	}
	binaryExists, err := legacyBinaryAvailability(system.executable)
	if err != nil {
		return nil, nil, err
	}
	current := &windowsLegacyRecord{
		Registration: config,
		Profile:      profile,
		WasRunning:   status.State == svc.Running,
		BinaryExists: binaryExists,
	}
	if adapter.guid != emptyWindowsGUID {
		if record != nil && adapter.guid == record.Adapter && status.State != svc.Stopped {
			// Stable proof from a previous LocalSystem preflight. For a live
			// rollback with a new GUID, re-prove the protected key below.
			current.Adapter = adapter.guid
		} else {
			if err := system.verifyLegacyAdapter(status, adapter, profile); err != nil {
				return nil, nil, err
			}
			current.Adapter = adapter.guid
		}
	} else if status.State == svc.Running {
		return nil, nil, fmt.Errorf("%w: active service has no verified Soha interface", errWindowsLegacyForeign)
	} else if record == nil {
		if !systemIsLocalSystem() {
			return nil, nil, fmt.Errorf("%w: initial migration requires LocalSystem DPAPI verification", errWindowsLegacyForeign)
		}
		if _, err := system.legacyPublicKey(profile); err != nil {
			return nil, nil, err
		}
	}
	return record, current, nil
}

// When a foreign alias exists this returns its stable identity only for the
// live legacy-service proof. No interface is written by migration.
func (system *WindowsSystem) inspectFreeLegacyAlias(allowWintun bool) (windowsAdapter, error) {
	rows, err := windowsAdapterTable()
	if err != nil {
		return windowsAdapter{}, err
	}
	record, err := system.loadAdapterRecord()
	if err != nil {
		return windowsAdapter{}, err
	}
	var found windowsAdapter
	for _, row := range rows {
		isPublicAlias := strings.EqualFold(windows.UTF16ToString(row.Alias[:]), endpointInterfaceName)
		knownGUID := record.Actual != emptyWindowsGUID && row.InterfaceGuid == record.Actual
		if !isPublicAlias && !knownGUID {
			continue
		}
		if row.InterfaceGuid == emptyWindowsGUID || row.InterfaceLuid == 0 {
			return windowsAdapter{}, fmt.Errorf("%w: alias has no complete GUID/LUID identity", errWindowsAdapterConflict)
		}
		if allowWintun && knownGUID && isPublicAlias {
			continue
		}
		if found.guid != emptyWindowsGUID {
			return windowsAdapter{}, fmt.Errorf("%w: multiple interface identities match the protected record or alias", errWindowsAdapterConflict)
		}
		found = windowsAdapter{guid: row.InterfaceGuid, luid: winipcfg.LUID(row.InterfaceLuid)}
	}
	if found.guid != emptyWindowsGUID {
		return found, errWindowsAdapterConflict
	}
	return found, nil
}

func validateLegacyRegistration(config mgr.Config, executable, profilePath string) error {
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(args) != 3 || !filepath.IsAbs(executable) || !filepath.IsAbs(args[0]) ||
		!strings.EqualFold(filepath.Clean(args[0]), filepath.Clean(executable)) || args[1] != "/tunnelservice" ||
		!filepath.IsAbs(args[2]) || !strings.EqualFold(filepath.Clean(args[2]), filepath.Clean(profilePath)) {
		return fmt.Errorf("%w: legacy SCM command does not match the configured executable and profile", errWindowsLegacyForeign)
	}
	localSystem := strings.EqualFold(config.ServiceStartName, "LocalSystem") ||
		strings.EqualFold(config.ServiceStartName, `NT AUTHORITY\SYSTEM`)
	validStart := config.StartType == mgr.StartAutomatic || config.StartType == mgr.StartManual || config.StartType == mgr.StartDisabled
	if !localSystem || !validStart || config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		config.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED || config.ErrorControl != mgr.ErrorNormal ||
		config.DisplayName != "WireGuard Tunnel: "+endpointInterfaceName || len(config.Dependencies) != 2 ||
		!slices.ContainsFunc(config.Dependencies, func(s string) bool { return strings.EqualFold(s, "Nsi") }) ||
		!slices.ContainsFunc(config.Dependencies, func(s string) bool { return strings.EqualFold(s, "TcpIp") }) {
		return fmt.Errorf("%w: unexpected legacy SCM registration", errWindowsLegacyForeign)
	}
	return nil
}

func (system *WindowsSystem) readLegacyProfile(record *windowsLegacyRecord) ([]byte, error) {
	profile, err := readWindowsProtectedFile(system.configPath, legacyProfileLimit)
	if err != nil {
		return nil, err
	}
	if !isLegacyWindowsDPAPI(profile) {
		return nil, errors.New("legacy profile has an invalid DPAPI envelope")
	}
	if record != nil && sha256.Sum256(profile) != sha256.Sum256(record.Profile) {
		return nil, errors.New("legacy profile changed after preparation")
	}
	return profile, nil
}

func isLegacyWindowsDPAPI(profile []byte) bool {
	// Version 1 followed by the DPAPI provider GUID in Windows byte order.
	header := []byte{1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb}
	return len(profile) > 64 && bytes.HasPrefix(profile, header)
}

func (system *WindowsSystem) restoreLegacyProfile(record *windowsLegacyRecord) error {
	_, err := system.readLegacyProfile(record)
	if errors.Is(err, os.ErrNotExist) {
		return writeWindowsProtectedFile(system.configPath, record.Profile, false)
	}
	return err
}

func systemIsLocalSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

func (system *WindowsSystem) legacyPublicKey(profile []byte) (wgtypes.Key, error) {
	plain, err := unprotectSecret(profile, endpointInterfaceName)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("%w: legacy LocalSystem DPAPI profile does not decrypt", errWindowsLegacyForeign)
	}
	defer clear(plain)
	prefix := []byte("[Interface]\nPrivateKey = ")
	if !bytes.HasPrefix(plain, prefix) {
		return wgtypes.Key{}, fmt.Errorf("%w: legacy profile does not contain Soha interface identity", errWindowsLegacyForeign)
	}
	value, _, _ := bytes.Cut(plain[len(prefix):], []byte{'\n'})
	legacy, err := wgtypes.ParseKey(string(value))
	if err != nil || legacy == (wgtypes.Key{}) {
		return wgtypes.Key{}, fmt.Errorf("%w: legacy profile key is invalid", errWindowsLegacyForeign)
	}
	defer clear(legacy[:])
	keyPath := filepath.Join(filepath.Dir(system.configPath), "wireguard.key.dpapi")
	raw, err := readWindowsProtectedFile(keyPath, 4096)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("%w: read current endpoint identity: %v", errWindowsLegacyForeign, err)
	}
	expected, err := unprotectSecret(raw, privateKeyDescription)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("%w: current endpoint identity does not decrypt", errWindowsLegacyForeign)
	}
	defer clear(expected)
	if !bytes.Equal(value, bytes.TrimSpace(expected)) {
		return wgtypes.Key{}, fmt.Errorf("%w: legacy profile belongs to a different endpoint identity", errWindowsLegacyForeign)
	}
	return legacy.PublicKey(), nil
}

func (system *WindowsSystem) verifyLegacyAdapter(status svc.Status, adapter windowsAdapter, profile []byte) error {
	if status.State != svc.Running || status.ProcessId == 0 {
		return fmt.Errorf("%w: named adapter has no running owned legacy service", errWindowsAdapterConflict)
	}
	if !systemIsLocalSystem() {
		return fmt.Errorf("%w: active tunnel requires LocalSystem DPAPI verification", errWindowsLegacyForeign)
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, status.ProcessId)
	if err != nil {
		return fmt.Errorf("%w: query legacy service process", errWindowsLegacyForeign)
	}
	defer func() { _ = windows.CloseHandle(process) }()
	var image [32768]uint16
	length := uint32(len(image))
	if err := windows.QueryFullProcessImageName(process, 0, &image[0], &length); err != nil ||
		!strings.EqualFold(filepath.Clean(windows.UTF16ToString(image[:length])), filepath.Clean(system.executable)) {
		return fmt.Errorf("%w: active legacy service image changed", errWindowsLegacyForeign)
	}
	key, err := system.legacyPublicKey(profile)
	if err != nil {
		return err
	}
	if _, err := adapter.interfaceRow(endpointInterfaceName); err != nil {
		return err
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	legacy, err := client.Device(endpointInterfaceName)
	if err != nil || legacy == nil || legacy.PublicKey != key {
		return fmt.Errorf("%w: named adapter does not have the protected endpoint key", errWindowsLegacyForeign)
	}
	_, err = adapter.interfaceRow(endpointInterfaceName)
	return err
}

func legacyBinaryAvailability(path string) (bool, error) {
	err := regularFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: legacy executable cannot be verified: %v", errWindowsLegacyForeign, err)
	}
	return true, nil
}

func setLegacyStartType(service *mgr.Service, startType uint32) error {
	return windows.ChangeServiceConfig(
		service.Handle, windows.SERVICE_NO_CHANGE, startType, windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil,
	)
}

func waitLegacyService(ctx context.Context, service *mgr.Service, wanted svc.State) error {
	ticker := time.NewTicker(wireGuardPollPeriod)
	defer ticker.Stop()
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == wanted {
			return nil
		}
		if wanted == svc.Running && status.State == svc.Stopped {
			return errors.New("old WireGuard service stopped during recovery")
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for legacy WireGuard SCM state %d: %w", wanted, ctx.Err())
		case <-ticker.C:
		}
	}
}
