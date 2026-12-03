//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const legacyWorkerPrefix = "SohaNetworkMigration-"

func invokeLegacyMigration(action string) (result error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if user != nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return runLocalSystemMaintenance(action)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err := endpointservice.VerifyWindowsMigrationImage(executable); err != nil {
		return err
	}
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	name := legacyWorkerPrefix + id.String()

	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.CreateService(name, executable, mgr.Config{
		StartType: mgr.StartManual, ServiceStartName: "LocalSystem",
	}, "legacy-worker", name)
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }()
	defer func() {
		if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			result = errors.Join(result, fmt.Errorf("remove Windows endpoint maintenance service: %w", err))
		}
	}()
	if err := service.Start(action); err != nil {
		return err
	}
	// Mark the one-shot registration for deletion while keeping its handle
	// open to read the actual completion code.
	if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return err
	}
	if err := waitServiceState(service, svc.Stopped, 45*time.Second); err != nil {
		return err
	}
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.Win32ExitCode != 0 || status.ServiceSpecificExitCode != 0 {
		return fmt.Errorf("the Windows endpoint maintenance step %s failed; see the Soha Network Service event log", action)
	}
	return nil
}

func runLegacyWorker(name string) error {
	if !strings.HasPrefix(name, legacyWorkerPrefix) {
		return errors.New("invalid WireGuard migration service name")
	}
	if _, err := windows.GUIDFromString(strings.TrimPrefix(name, legacyWorkerPrefix)); err != nil {
		return err
	}
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isService {
		return errors.New("WireGuard migration worker requires the Windows service manager")
	}
	return svc.Run(name, legacyWorker{})
}

type legacyWorker struct{}

func (legacyWorker) Execute(args []string, _ <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	if len(args) != 2 {
		return true, 1
	}
	changes <- svc.Status{State: svc.Running}
	if err := runLocalSystemMaintenance(args[1]); err != nil {
		if log, logErr := eventlog.Open(serviceName); logErr == nil {
			_ = log.Error(1, "Windows endpoint maintenance "+args[1]+": "+err.Error())
			_ = log.Close()
		}
		return true, 1
	}
	return false, 0
}

func runLocalSystemMaintenance(action string) error {
	path, err := serviceConfigPath()
	if err != nil {
		return err
	}
	maintenance, err := endpointservice.ResolveWindowsEndpointMaintenance(path, onboardingPublisherSHA256)
	if err != nil {
		return err
	}
	switch action {
	case "channel-removal-check":
		return maintenance.CheckNativeChannelRemoval()
	case "channel-removal-finalize":
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		localOnly, err := maintenance.Remove(ctx)
		if err == nil && localOnly {
			if log, logErr := eventlog.Open(serviceName); logErr == nil {
				_ = log.Warning(1, "Local endpoint materials removed. No trusted Core removal receipt was available.")
				_ = log.Close()
			}
		}
		return err
	case "install-check":
		return checkInstalledEnrollment(maintenance)
	case "legacy-preflight", "legacy-stop", "legacy-restore", "legacy-commit":
		return runLegacyMigration(action, maintenance)
	default:
		return errors.New("unsupported Soha maintenance operation")
	}
}
