//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func runLegacyMigration(command string, maintenance endpointservice.WindowsEndpointMaintenance) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if command == "legacy-preflight" || command == "legacy-stop" {
		if err := upgradeRuntimeQuiescent(ctx, maintenance); err != nil {
			return err
		}
	}
	if maintenance.Mode != endpointservice.WindowsMaintenanceManual {
		return nil
	}
	system, err := newPlatformSystem(*maintenance.Config)
	if err != nil {
		return err
	}
	switch command {
	case "legacy-preflight":
		return system.PreflightLegacyTunnel(ctx)
	case "legacy-stop":
		return system.StopLegacyTunnel(ctx)
	case "legacy-restore":
		return system.RestoreLegacyTunnel(ctx)
	case "legacy-commit":
		return system.CommitLegacyTunnel(ctx)
	default:
		return errors.New("unsupported legacy migration action")
	}
}

func upgradeRuntimeQuiescent(ctx context.Context, maintenance endpointservice.WindowsEndpointMaintenance) error {
	manager, service, err := openService()
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	defer func() { _ = service.Close() }()

	state, err := service.Query()
	if err != nil || state.State == svc.Stopped {
		return err
	}
	if state.State != svc.Running {
		return errors.New("wait for Soha Network Service to finish changing state before upgrading")
	}
	status, err := endpointservice.CallWindowsMaintenanceIPC(ctx, "status")
	if err != nil {
		return err
	}
	if status.State == endpointservice.StateAwaitingEnrollment && maintenance.Mode != endpointservice.WindowsMaintenanceActive &&
		maintenance.Mode != endpointservice.WindowsMaintenanceManual {
		return nil
	}
	if status.State != endpointservice.StateDisconnected || status.SessionID != "" {
		return errors.New("disconnect Soha VPN and finish network recovery before upgrading")
	}
	if maintenance.Mode != endpointservice.WindowsMaintenanceManual {
		return maintenance.CheckManagedProxyQuiescent()
	}
	previous, err := service.Config()
	if err != nil {
		return err
	}
	image, err := windows.DecomposeCommandLine(previous.BinaryPathName)
	if err != nil || len(image) != 1 {
		return errors.New("cannot identify the current Soha service image")
	}
	manifest := filepath.Join(filepath.Dir(image[0]), "network-components.json")
	_, manifestErr := os.Lstat(manifest)
	if manifestErr != nil && !errors.Is(manifestErr, os.ErrNotExist) {
		return manifestErr
	}
	if maintenance.Config.MihomoConfigured() || manifestErr == nil {
		proxy, err := endpointservice.CallProxyIPC(ctx, "proxy_status", nil, nil)
		if err != nil {
			return err
		}
		if proxy.Process.Ownership == "soha_owned" && proxy.Process.PID != 0 {
			return errors.New("stop the Soha-managed proxy before upgrading")
		}
	}
	return nil
}
