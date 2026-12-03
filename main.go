package main

import (
	"context"
	"embed"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

const fallbackAppVersion = "0.2.0"

var appBuildVersion string

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/trayicon.png
var trayIcon []byte

func main() {
	if err := validateTask112Demo(); err != nil {
		appLog.Error("demo configuration invalid", "error", err)
		os.Exit(1)
	}
	instance, err := loadAppInstance()
	if err != nil {
		appLog.Error("application paths unavailable", "component", "startup", "event", "app.paths.unavailable", "error", err, "error_type", logErrorType(err))
		os.Exit(1)
	}
	configPath, logDirectory := instance.configPath, instance.logDirectory
	appVersion := resolvedAppVersion()
	logCloser, err := configureAppLogging(logDirectory, appVersion)
	if err != nil {
		appLog.Warn("file logging unavailable", "component", "startup", "event", "app.logging.file_unavailable", "error", err, "error_type", logErrorType(err))
	} else {
		defer logCloser.Close()
	}
	appLog.Info("application started", "component", "startup", "event", "app.started", "platform", runtime.GOOS, "arch", runtime.GOARCH)
	config := newConfigStore(configPath)
	configDir := applicationExecutableDir()
	presetURL, presetErr := loadMachineServerPreset(configDir)
	if presetErr != nil && !os.IsNotExist(presetErr) {
		appLog.Warn("machine server preset ignored", "component", "startup", "event", "app.configuration.preset_ignored", "error", presetErr, "error_type", logErrorType(presetErr))
	}
	allocatorURL, allocatorErr := loadHostedAllocatorConfiguration(configDir)
	if allocatorErr != nil && !os.IsNotExist(allocatorErr) {
		appLog.Warn("hosted allocator configuration ignored", "component", "startup", "event", "app.configuration.allocator_ignored", "error", allocatorErr, "error_type", logErrorType(allocatorErr))
	}
	allocationContext, cancelAllocation := context.WithTimeout(context.Background(), hostedAllocationTimeout)
	serverConfig := initialServerConfiguration(allocationContext, config, presetURL, allocatorURL, nil)
	cancelAllocation()
	serverURL, locked, source, credentialsBlocked := serverConfig.ServerURL, serverConfig.Locked, serverConfig.Source, serverConfig.CredentialsBlocked
	deviceID, err := loadOrCreateDeviceID(filepath.Join(filepath.Dir(configPath), "device-id"))
	if err != nil {
		appLog.Error("device identity unavailable", "component", "startup", "event", "app.device.identity_unavailable", "error", err, "error_type", logErrorType(err))
		os.Exit(1)
	}
	hostname, hostnameErr := os.Hostname()
	if hostnameErr != nil {
		appLog.Warn("device hostname unavailable", "component", "startup", "event", "app.device.hostname_unavailable", "error", hostnameErr, "error_type", logErrorType(hostnameErr))
	}
	hostname = strings.TrimSpace(hostname)
	deviceType, reportedFacts := collectEndpointInventory(appVersion, time.Now())

	host, err := newAppHost(
		application.AssetFileServerFS(assets),
		serverURL,
		config,
		locked,
		source,
		AppInfo{
			Name:            "Soha",
			Version:         appVersion,
			Platform:        runtime.GOOS,
			Arch:            runtime.GOARCH,
			DeviceID:        deviceID,
			Hostname:        hostname,
			DeviceType:      deviceType,
			ReportedFacts:   &reportedFacts,
			LogDirectory:    logDirectory,
			UpdateSupported: false,
		},
		instance.keyring(systemKeyring{}),
	)
	if err != nil {
		appLog.Error("server configuration invalid", "component", "startup", "event", "app.server.configuration_invalid", "error", err, "error_type", logErrorType(err))
		os.Exit(1)
	}
	host.credentialsBlocked.Store(credentialsBlocked)
	host.networkDisabled = instance.networkDisabled
	host.setServerResolution(serverConfig.PresetURL, serverConfig.HostedAllocatorURL, serverConfig.MachineAllocations, serverConfig.HostedAllocation)

	catalogPath := strings.TrimSpace(os.Getenv("SOHA_APP_SOFTWARE_CATALOG"))
	var catalog softwareCatalog
	if catalogPath != "" {
		catalog = fileSoftwareCatalog{path: catalogPath}
	} else {
		catalog = activeServerSoftwareCatalog{host: host}
	}
	runtimeAPI := &appRuntime{
		networkDisabled:           instance.networkDisabled,
		version:                   appVersion,
		software:                  newSoftwareLibrary(catalog),
		networkCall:               endpointservice.CallIPC,
		networkMihomoCall:         endpointservice.CallMihomoIPC,
		networkAdmissionCall:      endpointservice.CallAdmissionIPC,
		networkAdmissionScopeCall: endpointservice.CallAdmissionUIScopeIPC,
		openAdmissionProfile:      openNativeAdmissionProfile,
		networkLinkStatus:         collectNetworkLinkStatus,
	}
	runtimeAPI.software.downloadDir = instance.downloadDir
	runtimeAPI.deviceID = deviceID
	runtimeAPI.executableDir = configDir
	runtimeAPI.downloadDir = instance.downloadDir
	runtimeAPI.logDirectory = logDirectory
	runtimeAPI.networkDoctorFactory = func() networkDoctorRunner {
		return newNetworkDoctor(runtimeAPI, host)
	}
	host.setRuntimeAPI(wrapTask112Demo(runtimeAPI))

	var window *application.WebviewWindow
	app := application.New(application.Options{
		Name:        instance.title,
		Description: "Soha endpoint client",
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: instance.id,
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				appLog.Info("second application instance received", "component", "runtime", "event", "app.second_instance.received")
				if window == nil {
					return
				}
				activateMainWindow(window)
			},
		},
		Assets: application.AssetOptions{
			Handler: host,
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		Windows: application.WindowsOptions{WebviewUserDataPath: instance.webviewDir},
	})
	runtimeAPI.software.openFile = app.Browser.OpenFile
	if err := configureAppUpdater(app.Context(), runtimeAPI, app.Updater); err != nil {
		appLog.Warn("application updates are unavailable", "component", "updater", "event", "app.updater.unavailable", "error", err, "error_type", logErrorType(err))
	}
	host.appInfo.UpdateSupported = runtimeAPI.updater != nil
	if runtimeAPI.updater != nil {
		host.appInfo.UpdateState = string(runtimeAPI.updater.State())
	}

	host.setOpenLogDirectory(func() error {
		if err := os.MkdirAll(logDirectory, 0o700); err != nil {
			return err
		}
		return app.Browser.OpenFile(logDirectory)
	})
	host.setOpenBrowserURL(app.Browser.OpenURL)
	host.meshWorkspaceDialog = func() (string, error) {
		return app.Dialog.OpenFile().CanChooseFiles(false).CanChooseDirectories(true).PromptForSingleSelection()
	}
	if runtime.GOOS == "darwin" {
		host.meshConfirmManaged = func(ctx context.Context, title, message string) bool {
			if window == nil || ctx.Err() != nil {
				return false
			}
			confirmed := make(chan bool, 1)
			dialog := app.Dialog.Question().SetTitle(title).SetMessage(message).AttachToWindow(window)
			dialog.AddButton("取消").SetAsDefault().SetAsCancel().OnClick(func() { confirmed <- false })
			dialog.AddButton("确认").OnClick(func() { confirmed <- true })
			dialog.Show()
			timer := time.NewTimer(2 * time.Minute)
			defer timer.Stop()
			select {
			case ok := <-confirmed:
				return ok && ctx.Err() == nil
			case <-ctx.Done():
				return false
			case <-timer.C:
				return false
			}
		}
	}
	if supportsNativePersonalExport(runtime.GOOS) {
		host.personalArchiveDialog = func() (string, error) {
			return app.Dialog.SaveFile().SetFilename("personal-data.tar").AddFilter("TAR archive", "*.tar").PromptForSingleSelection()
		}
	}

	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:                      instance.title,
		Width:                      1100,
		Height:                     760,
		MinWidth:                   960,
		MinHeight:                  640,
		DefaultContextMenuDisabled: true,
		DevToolsEnabled:            false,
		Mac: application.MacWindow{
			InvisibleTitleBarHeight: 50,
			Backdrop:                application.MacBackdropTranslucent,
			TitleBar:                application.MacTitleBarHiddenInset,
		},
		BackgroundColour: application.NewRGB(247, 248, 250),
		URL:              "/",
	})
	host.meshOpenInbox = func() {
		activateMainWindow(window)
		window.ExecJS("window.dispatchEvent(new Event('soha-mesh-open-inbox'))")
	}
	window.RegisterHook(events.Common.WindowClosing, func(event *application.WindowEvent) {
		window.Hide()
		event.Cancel()
	})
	if runtime.GOOS == "darwin" {
		app.Event.RegisterApplicationEventHook(events.Mac.ApplicationShouldHandleReopen, func(event *application.ApplicationEvent) {
			activateMainWindow(window)
			event.Cancel()
		})
	}
	positions := &windowPositionStore{path: instance.companionPath}
	companionWindow := newCompanionWindow(app, positions)
	configureSystemTray(app, window, companionWindow, trayIcon)
	if !instance.networkDisabled {
		app.OnShutdown(func() { endpointservice.ReleaseAdmissionUIScope(host.nativeUIScopeSnapshot()) })
		go endpointservice.RunNativeUIPresenceWithScope(app.Context(), host.nativeUIScopeSnapshot)
	}

	if err := app.Run(); err != nil {
		appLog.Error("application runtime stopped with an error", "component", "runtime", "event", "app.runtime.failed", "error", err, "error_type", logErrorType(err))
		os.Exit(1)
	}
}

func activateMainWindow(window interface {
	Restore()
	Show() application.Window
	Focus()
}) {
	window.Restore()
	window.Show()
	window.Focus()
}

func resolvedAppVersion() string {
	if version := strings.TrimSpace(appBuildVersion); version != "" {
		return version
	}
	build, ok := debug.ReadBuildInfo()
	if ok && build.Main.Version != "" && build.Main.Version != "(devel)" {
		return build.Main.Version
	}
	return fallbackAppVersion
}
