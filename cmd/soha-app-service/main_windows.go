//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/debug"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName        = "SohaNetworkService"
	serviceDisplayName = "Soha Network Service"
	serviceDescription = "Applies Soha endpoint WireGuard and optional mihomo proxy policy."
	defaultVersion     = "0.2.0"
)

var serviceVersion string
var hostedAllocatorURL string
var onboardingPublisherSHA256 string

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 2 && args[0] == "legacy-worker" {
		if err := runLegacyWorker(args[1]); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if handled, err := endpointservice.RunNativeInterceptionUserHelper(args); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, "Native user operation failed")
			return 1
		}
		return 0
	}

	command := "run"
	if len(args) == 1 {
		command = args[0]
	}
	if len(args) > 1 {
		return usage()
	}
	var err error
	switch command {
	case "run":
		err = runService(false)
	case "debug":
		err = runService(true)
	case "install":
		err = installService()
	case "install-check":
		err = checkServiceReadiness()
	case "legacy-preflight", "legacy-stop", "legacy-restore", "legacy-commit":
		err = invokeLegacyMigration(command)
	case "uninstall":
		err = uninstallService()
	case "start":
		err = startService()
	case "stop":
		err = stopService()
	case "version":
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"name": "soha-app-service", "version": resolvedVersion()})
		return 0
	case "channel-removal-check":
		err = invokeLegacyMigration(command)
	case "clipboard-guard":
		err = endpointservice.RunClipboardGuard(os.Stdin, os.Stdout)
	case "eap-user-helper":
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		err = endpointservice.RunEAPUserHelper(ctx, os.Stdin, os.Stdout)
	default:
		return usage()
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func usage() int {
	_, _ = fmt.Fprintln(os.Stderr, "usage: soha-app-service [run|debug|install|uninstall|start|stop|version]")
	return 2
}

func runService(isDebug bool) error {
	configPath, err := serviceConfigPath()
	if err != nil {
		return err
	}
	if isDebug {
		return debug.Run(serviceName, &serviceHandler{configPath: configPath, logger: slog.New(slog.NewJSONHandler(os.Stdout, nil))})
	}
	log, err := eventlog.Open(serviceName)
	if err != nil {
		return fmt.Errorf("open Windows event log: %w", err)
	}
	defer log.Close()
	logger := slog.New(slog.NewTextHandler(eventLogWriter{log}, nil))
	return svc.Run(serviceName, &serviceHandler{configPath: configPath, logger: logger})
}

type eventLogWriter struct{ log *eventlog.Log }

func (writer eventLogWriter) Write(payload []byte) (int, error) {
	if err := writer.log.Info(1, string(payload)); err != nil {
		return 0, err
	}
	return len(payload), nil
}

type serviceHandler struct {
	configPath string
	logger     *slog.Logger
}

func (handler *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	run, err := handler.prepareRuntime()
	if err != nil {
		handler.logger.Error("endpoint service initialization failed", "event", "endpoint_service.initialization.failed", "error", err.Error())
		return false, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	if executable, err := os.Executable(); err == nil {
		if err := endpointservice.StartHostedAliasIPC(ctx, executable, hostedAllocatorURL, handler.logger); err != nil {
			handler.logger.Warn("hosted device alias unavailable", "event", "endpoint_service.hosted_alias.unavailable")
		}
	}
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	status := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	changes <- status
	for {
		select {
		case request, ok := <-requests:
			if !ok {
				cancel()
				err = <-done
				if err != nil {
					return false, 1
				}
				return false, 0
			}
			switch request.Cmd {
			case svc.Interrogate:
				changes <- status
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				err = <-done
				if err != nil {
					handler.logger.Error("endpoint service shutdown failed", "event", "endpoint_service.shutdown.failed", "error", err.Error())
					return false, 1
				}
				return false, 0
			}
		case err = <-done:
			cancel()
			if err != nil {
				handler.logger.Error("endpoint service runtime failed", "event", "endpoint_service.runtime.failed", "error", err.Error())
				return false, 1
			}
			return false, 0
		}
	}
}

func (handler *serviceHandler) prepareRuntime() (func(context.Context) error, error) {
	if _, err := os.Lstat(handler.configPath); errors.Is(err, os.ErrNotExist) {
		if onboardingPublisherSHA256 != "" {
			executable, err := os.Executable()
			if err != nil {
				return nil, err
			}
			onboarding, err := endpointservice.NewWindowsOnboardingService(onboardingPublisherSHA256, executable, resolvedVersion())
			if err != nil {
				return nil, err
			}
			onboarding.SetEnrollmentCapabilities(windowsEnrollmentCapabilities)
			return func(ctx context.Context) error { return runEndpointOnboarding(ctx, onboarding, handler.logger) }, nil
		}
		listener, err := endpointservice.ListenBootstrapIPC()
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) error {
			return endpointservice.ServeBootstrapIPC(ctx, listener, handler.logger)
		}, nil
	} else if err != nil {
		return nil, err
	}
	if err := endpointservice.VerifyWindowsServiceConfig(handler.configPath); err != nil {
		return nil, err
	}
	runtime, err := newEndpointRuntime(handler.configPath, resolvedVersion(), handler.logger)
	if err != nil {
		return nil, err
	}
	return runtime.Run, nil
}

func checkServiceReadiness() error {
	manager, service, err := openService()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	defer func() { _ = service.Close() }()
	if err := checkServiceImage(service); err != nil {
		return err
	}
	if err := invokeLegacyMigration("install-check"); err != nil {
		return err
	}
	status, err := installedServiceStatus()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(status)
}

func checkInstalledEnrollment(maintenance endpointservice.WindowsEndpointMaintenance) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, err := endpointservice.CallWindowsMaintenanceIPC(ctx, "status")
	if err != nil {
		return err
	}
	switch maintenance.Mode {
	case endpointservice.WindowsMaintenanceManual, endpointservice.WindowsMaintenanceActive:
		if maintenance.Config == nil || status.State == endpointservice.StateAwaitingEnrollment ||
			status.RuntimeID != maintenance.Config.RuntimeID || status.DeviceID != maintenance.Config.DeviceID {
			return errors.New("the Soha Network Service runtime does not match its protected enrollment")
		}
		return nil
	case endpointservice.WindowsMaintenanceBootstrap, endpointservice.WindowsMaintenancePending:
		if status.State != endpointservice.StateAwaitingEnrollment || status.Diagnostic != "" {
			return errors.New("the Soha Network Service did not enter enrollment mode")
		}
	case endpointservice.WindowsMaintenanceRecovery:
		// Credential confirmation can hold the runtime lock while the
		// protected record independently establishes recovery mode.
		if status.State != endpointservice.StateAwaitingEnrollment ||
			status.Diagnostic != "" && status.Diagnostic != "endpoint_credentials_recovery_required" {
			return errors.New("the Soha Network Service did not enter protected credential recovery")
		}
	default:
		return errors.New("unexpected protected enrollment mode")
	}
	_, err = endpointservice.CallWindowsMaintenanceIPC(ctx, "disconnect")
	var ipcErr *endpointservice.IPCError
	if !errors.As(err, &ipcErr) || ipcErr.Code != "endpoint_not_enrolled" {
		return errors.New("endpoint awaiting enrollment or recovery accepted a network operation")
	}
	return nil
}

func checkServiceImage(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running || status.ProcessId == 0 {
		return errors.New("the Soha Network Service is not running")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, status.ProcessId)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(process) }()

	name := make([]uint16, 32768)
	size := uint32(len(name))
	if err := windows.QueryFullProcessImageName(process, 0, &name[0], &size); err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(windows.UTF16ToString(name[:size])), filepath.Clean(executable)) {
		return errors.New("the Soha Network Service is running a different installed executable")
	}
	return nil
}

func serviceConfigPath() (string, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", fmt.Errorf("resolve ProgramData: %w", err)
	}
	return filepath.Join(programData, "OpenSoha", "Soha", "service.json"), nil
}

func installService() error {
	if err := invokeLegacyMigration("channel-removal-check"); err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	configuration := mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, DisplayName: serviceDisplayName, Description: serviceDescription, StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal, DelayedAutoStart: true, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED}
	service, err := manager.OpenService(serviceName)
	created := errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
	switch {
	case created:
		service, err = manager.CreateService(serviceName, executable, configuration)
		if err != nil {
			return fmt.Errorf("create Soha Network Service: %w", err)
		}
	case err != nil:
		return fmt.Errorf("open Soha Network Service for update: %w", err)
	default:
		if err := updateInstalledService(service, configuration, executable); err != nil {
			_ = service.Close()
			return fmt.Errorf("update Soha Network Service: %w", err)
		}
	}
	defer service.Close()
	if created {
		if err := eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil {
			_ = service.Delete()
			return err
		}
	}
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Running {
		if err := invokeLegacyMigration("install-check"); err == nil {
			return nil
		}
		if err := stopOpenedService(service); err != nil {
			return err
		}
	}
	if err := service.Start(); err != nil {
		return err
	}
	if err := waitServiceState(service, svc.Running, 30*time.Second); err != nil {
		return err
	}
	return invokeLegacyMigration("install-check")
}

func installedServiceStatus() (endpointservice.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return endpointservice.CallWindowsMaintenanceIPC(ctx, "status")
}

func updateInstalledService(service *mgr.Service, config mgr.Config, executable string) error {
	prior, err := endpointservice.WindowsInstalledServiceImage()
	if err != nil {
		return err
	}
	if err := endpointservice.VerifyWindowsMigrationImage(prior); err != nil {
		return err
	}
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Running {
		if err := checkServiceImage(service); err != nil {
			return err
		}
	}
	config.BinaryPathName = windows.EscapeArg(executable)
	return service.UpdateConfig(config)
}

func startService() error {
	manager, service, err := openService()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	defer service.Close()
	status, err := service.Query()
	if err != nil || status.State == svc.Running {
		return err
	}
	if err := service.Start(); err != nil {
		return err
	}
	return waitServiceState(service, svc.Running, 30*time.Second)
}

func stopService() error {
	manager, service, err := openService()
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	defer service.Close()
	return stopOpenedService(service)
}

func uninstallService() error {
	if err := invokeLegacyMigration("channel-removal-check"); err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Running {
		if err := checkServiceImage(service); err != nil {
			return err
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	installed, err := endpointservice.WindowsInstalledServiceImage()
	if err != nil || !strings.EqualFold(installed, executable) {
		return errors.New("uninstall requires the registered Soha Network Service image")
	}
	if err := endpointservice.VerifyWindowsMigrationImage(installed); err != nil {
		return err
	}
	if err := stopOpenedService(service); err != nil {
		return err
	}
	stopped, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Stopped && (stopped.Win32ExitCode != 0 || stopped.ServiceSpecificExitCode != 0) {
		return errors.New("the Soha Network Service did not confirm network cleanup; keep the service for repair")
	}
	if err := invokeLegacyMigration("channel-removal-finalize"); err != nil {
		return err
	}
	if err := service.Delete(); err != nil {
		return err
	}
	if err := eventlog.Remove(serviceName); err != nil {
		return err
	}
	return nil
}

func openService() (*mgr.Mgr, *mgr.Service, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	service, err := manager.OpenService(serviceName)
	if err != nil {
		_ = manager.Disconnect()
		return nil, nil, err
	}
	return manager, service, nil
}

func stopOpenedService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil || status.State == svc.Stopped {
		return err
	}
	if status.State != svc.StopPending {
		if _, err := service.Control(svc.Stop); err != nil {
			return err
		}
	}
	return waitServiceState(service, svc.Stopped, 30*time.Second)
}

func waitServiceState(service *mgr.Service, wanted svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == wanted {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("Windows service did not reach state %d", wanted)
}

func resolvedVersion() string {
	if serviceVersion != "" {
		return serviceVersion
	}
	return defaultVersion
}

var _ io.Writer = eventLogWriter{}

func newPlatformSystem(config endpointservice.Config) (*endpointservice.WindowsSystem, error) {
	return endpointservice.NewWindowsSystem(config.WireGuardExecutable, config.TunnelConfigPath())
}

func configureBundledComponents(config *endpointservice.Config) error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	return config.ConfigureBundledMihomo(filepath.Dir(path))
}
