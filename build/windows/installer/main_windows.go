//go:build windows

// The Windows installers delegate SCM changes to this program so a subsequent
// process can recover an interrupted switch.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName        = "SohaNetworkService"
	serviceFile        = "soha-app-service.exe"
	appFile            = "soha-app.exe"
	helperFile         = "soha-app-installer.exe"
	presetFile         = "app-server-url.txt"
	recoveryFile       = "recovery-service.exe"
	maxInstallFileSize = 512 << 20
)

var (
	payloadFiles = []string{
		appFile, serviceFile, helperFile, "wintun.dll",
		"network-components.json", "mihomo/mihomo.exe",
		"third-party/NOTICE.txt", "third-party/Wintun-LICENSE.txt",
		"third-party/mihomo-LICENSE.txt", "third-party/mihomo-source.tar.gz",
	}
)

type installation struct {
	root    string
	private string
	manager *mgr.Mgr
}

type previousService struct {
	Config mgr.Config
	Active bool
	Hash   string
}

type transaction struct {
	Previous     *previousService
	Candidate    string
	Committed    bool
	RecoveryHash string
	UIConfig     *uiConfigChange
	MSI          *msiTransaction `json:",omitempty"`
}

func main() {
	err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && (strings.HasPrefix(args[0], "msi-") || args[0] == "launch") {
		return runMSI(args)
	}
	if len(args) == 0 || len(args) > 2 || !slices.Contains([]string{"install", "uninstall"}, args[0]) || (args[0] == "uninstall" && len(args) != 1) {
		return errors.New("invalid installer command")
	}
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return err
	}
	if err := verifyPath(programFiles, false); err != nil {
		return err
	}
	root := filepath.Join(programFiles, "OpenSoha", "Soha")
	for _, directory := range []string{filepath.Dir(root), root, filepath.Join(root, "versions")} {
		if err := ensureDirectory(directory, false); err != nil {
			return err
		}
	}
	private := filepath.Join(root, ".install-state")
	if err := ensureDirectory(private, true); err != nil {
		return err
	}
	if err := verifyPath(private, true); err != nil {
		return err
	}
	mutex, err := lock(filepath.Join(private, "transaction.lock"))
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(mutex) }()
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	install := installation{root: root, private: private, manager: manager}
	if err := install.rejectMSIOwnership(); err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if args[0] == "uninstall" {
		if !strings.EqualFold(executable, filepath.Join(root, helperFile)) {
			return errors.New("uninstall helper is outside the installed path")
		}
		return install.uninstall()
	}
	stage := filepath.Dir(executable)
	if !strings.EqualFold(filepath.Dir(stage), programFiles) || strings.EqualFold(stage, filepath.Dir(root)) {
		return errors.New("payload staging must be a direct child of Program Files")
	}
	preset := ""
	if len(args) == 2 {
		preset, err = validatedOrigin(args[1])
		if err != nil {
			return err
		}
	}
	candidate, err := install.install(stage, preset, nil)
	if err != nil {
		return err
	}
	fmt.Print(filepath.Base(candidate))
	return nil
}

func validatedOrigin(raw string) (string, error) {
	if len(raw) > 2048 || strings.ContainsAny(raw, "\\\"\r\n\t ") {
		return "", errors.New("/SERVER must contain a valid HTTP or HTTPS server origin")
	}
	address, err := url.Parse(raw)
	if err != nil || address.Hostname() == "" || (address.Scheme != "https" && address.Scheme != "http") || address.User != nil ||
		address.RawQuery != "" || address.ForceQuery || address.Fragment != "" || (address.EscapedPath() != "" && address.EscapedPath() != "/") {
		return "", errors.New("/SERVER must contain a valid HTTP or HTTPS server origin")
	}
	address.Path = ""
	return address.String(), nil
}

func (i installation) install(stage, preset string, msi *msiTransaction) (installed string, result error) {
	if err := verifyPath(stage, msi == nil); err != nil {
		return "", err
	}
	if err := verifyPayload(stage); err != nil {
		return "", err
	}
	if err := checkDiskSpace(stage); err != nil {
		return "", err
	}
	if msi == nil {
		if err := i.recover(); err != nil {
			return "", err
		}
	}
	previous, err := i.snapshot()
	if err != nil {
		return "", err
	}
	if msi != nil && !i.matchesMSIService(msi.PreviousOwner, previous) {
		return "", errors.New("existing Soha service does not match the active MSI owner")
	}
	if preset == "" && previous != nil {
		previousPath, _ := imagePath(previous.Config.BinaryPathName)
		preset, err = readPreset(filepath.Dir(previousPath))
		if err != nil {
			return "", err
		}
	}
	if err := command(filepath.Join(stage, serviceFile), "channel-removal-check"); err != nil {
		return "", err
	}
	if err := command(filepath.Join(stage, serviceFile), "legacy-preflight"); err != nil {
		return "", err
	}
	if msi == nil {
		if err := i.rememberLegacyFiles(previous); err != nil {
			return "", err
		}
	}

	candidate, err := i.stageCandidate(stage, preset)
	if err != nil {
		return "", err
	}
	journalWritten := false
	defer func() {
		if journalWritten {
			return
		}
		// If writing the journal had an ambiguous outcome, leave its
		// candidate and backup files available for the next invocation.
		if _, err := os.Lstat(i.transactionPath()); errors.Is(err, os.ErrNotExist) {
			i.removeUIConfigBackups()
			result = errors.Join(result, removePayload(candidate))
		}
	}()
	uiConfig, err := i.prepareUIConfig(previous, candidate)
	if err != nil {
		return "", err
	}
	// The installed helper provides recovery/uninstall even after the setup
	// process exits. Only replace it with a verified copy from this installer.
	if msi == nil {
		if err := copyAtomic(filepath.Join(stage, helperFile), filepath.Join(i.root, helperFile)); err != nil {
			return "", err
		}
	}
	recovery := filepath.Join(i.private, recoveryFile)
	if err := copyAtomic(filepath.Join(stage, serviceFile), recovery); err != nil {
		return "", err
	}
	recoveryHash, err := fileDigest(recovery)
	if err != nil {
		return "", err
	}
	tx := transaction{Previous: previous, Candidate: filepath.Base(candidate), RecoveryHash: recoveryHash, UIConfig: uiConfig, MSI: msi}
	if err := i.writeTransaction(tx); err != nil {
		return "", err
	}
	journalWritten = true
	nextService := filepath.Join(candidate, serviceFile)
	if err := i.switchService(tx, nextService); err != nil {
		return "", errors.Join(err, i.recoverTransaction(tx, false))
	}
	if msi != nil {
		msi.Ready = true
		if err := i.writeTransaction(tx); err != nil {
			return "", err
		}
		return candidate, nil
	}
	tx.Committed = true
	if err := i.writeTransaction(tx); err != nil {
		return "", errors.Join(err, i.recover())
	}
	if err := i.recover(); err != nil {
		return "", err
	}
	return candidate, nil
}

func (i installation) stageCandidate(stage, preset string) (string, error) {
	directory, err := os.MkdirTemp(filepath.Join(i.root, "versions"), ".staging-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	if err := setDirectoryACL(directory, false); err != nil {
		return "", err
	}
	for _, name := range []string{"mihomo", "third-party"} {
		if err := ensureDirectory(filepath.Join(directory, name), false); err != nil {
			return "", err
		}
	}
	for _, name := range append(slices.Clone(payloadFiles), "payload.json") {
		if err := copyAtomic(filepath.Join(stage, name), filepath.Join(directory, name)); err != nil {
			return "", err
		}
	}
	if preset != "" {
		if err := writeAtomic(filepath.Join(directory, presetFile), strings.NewReader(preset+"\n")); err != nil {
			return "", err
		}
	}
	if err := verifyPayload(directory); err != nil {
		return "", err
	}
	candidate := filepath.Join(filepath.Dir(directory), strings.Replace(filepath.Base(directory), ".staging-", "release-", 1))
	if err := moveAtomic(directory, candidate, false); err != nil {
		return "", err
	}
	return candidate, nil
}

func (i installation) switchService(tx transaction, next string) error {
	if err := command(next, "legacy-stop"); err != nil {
		return err
	}
	if tx.Previous != nil {
		if err := command(next, "stop"); err != nil {
			return err
		}
	}
	if err := i.changeUIConfig(tx.UIConfig, false); err != nil {
		return err
	}
	if tx.Previous != nil {
		if err := i.switchOwnedServiceImage(*tx.Previous, next); err != nil {
			return err
		}
	}
	for _, step := range []string{"install", "install-check"} {
		if err := command(next, step); err != nil {
			return err
		}
	}
	return i.verifyCandidate(next)
}

func (i installation) switchOwnedServiceImage(previous previousService, next string) error {
	// The same installer that verified the old NSIS registry and protected
	// directory moves the SCM pointer. The service command still accepts
	// only protected Program Files images, including its newly staged path.
	stopped, err := i.snapshot()
	if err != nil {
		return err
	}
	if stopped == nil || stopped.Active || stopped.Hash != previous.Hash || !reflect.DeepEqual(stopped.Config, previous.Config) {
		return errors.New("prior Soha service changed since the installer verified its ownership")
	}
	service, err := i.manager.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }()
	image, err := windows.UTF16PtrFromString(windows.EscapeArg(next))
	if err != nil {
		return err
	}
	return windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE,
		windows.SERVICE_NO_CHANGE, image, nil, nil, nil, nil, nil, nil)
}

func (i installation) verifyCandidate(next string) error {
	after, err := i.snapshot()
	if err != nil {
		return err
	}
	if after == nil || !after.Active || after.Config.StartType != mgr.StartAutomatic || !after.Config.DelayedAutoStart {
		return errors.New("service is not running with delayed automatic startup")
	}
	actual, _ := imagePath(after.Config.BinaryPathName)
	if !strings.EqualFold(actual, next) {
		return errors.New("new service did not report the staged executable path")
	}
	return nil
}

func (i installation) recover() error {
	tx, err := i.loadTransaction()
	if err != nil {
		return err
	}
	if tx == nil {
		i.removeUIConfigBackups()
		return nil
	}
	if tx.MSI != nil {
		return errors.New("installation recovery belongs to Windows Installer")
	}
	return i.recoverTransaction(*tx, tx.Committed)
}

func (i installation) loadTransaction() (*transaction, error) {
	path := i.transactionPath()
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := verifyPath(path, true); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var tx transaction
	err = json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&tx)
	_ = f.Close()
	if err != nil || !versionName.MatchString(tx.Candidate) {
		return nil, errors.New("invalid installation transaction")
	}
	if tx.MSI != nil && !i.validMSITransaction(tx) {
		return nil, errors.New("invalid MSI installation transaction")
	}
	return &tx, nil
}

func (i installation) recoverTransaction(tx transaction, commit bool) error {
	directory := filepath.Join(i.root, "versions", tx.Candidate)
	next := filepath.Join(directory, serviceFile)
	recovery := filepath.Join(i.private, recoveryFile)
	if err := verifyPath(recovery, true); err != nil {
		return err
	}
	if err := requireFileDigest(recovery, tx.RecoveryHash); err != nil {
		return err
	}
	if commit {
		if err := verifyPayload(directory); err != nil {
			return fmt.Errorf("verify committed payload: %w", err)
		}
		if tx.MSI == nil {
			if err := verifyCommittedUIConfig(tx.UIConfig); err != nil {
				return err
			}
		}
		if err := command(recovery, "legacy-commit"); err != nil {
			return err
		}
	} else {
		if err := i.rollback(tx, next, recovery); err != nil {
			return err
		}
		if tx.MSI != nil {
			if err := i.writeMSIOwner(tx.MSI.PreviousOwner); err != nil {
				return err
			}
		}
		if err := removePayload(directory); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(i.transactionPath()); err != nil {
		return err
	}
	_ = os.Remove(recovery)
	i.removeUIConfigBackups()
	return nil
}

func (i installation) rollback(tx transaction, next, recovery string) error {
	current, err := i.snapshotSCM(false)
	if err != nil {
		return err
	}
	previousPath := ""
	if tx.Previous != nil {
		previousPath, err = imagePath(tx.Previous.Config.BinaryPathName)
		if err != nil {
			return err
		}
		if err := i.ownedImage(previousPath); err != nil {
			return err
		}
		if err := requireFileDigest(previousPath, tx.Previous.Hash); err != nil {
			return err
		}
	}
	if current != nil {
		currentPath, _ := imagePath(current.Config.BinaryPathName)
		switch {
		case strings.EqualFold(currentPath, next):
			if err := command(recovery, "stop"); err != nil {
				return err
			}
		case strings.EqualFold(currentPath, previousPath):
			if current.Active && tx.UIConfig != nil {
				needsRestore, err := uiConfigNeedsRestore(*tx.UIConfig)
				if err != nil {
					return err
				}
				// A reboot can start the previous service during the switch,
				// with the candidate pin in memory. Restart it with its pin.
				if needsRestore {
					if err := command(recovery, "stop"); err != nil {
						return err
					}
				}
			}
		default:
			return errors.New("service image has changed outside the installation transaction")
		}
	}
	if err := i.changeUIConfig(tx.UIConfig, true); err != nil {
		return err
	}
	legacyErr := command(recovery, "legacy-restore")
	return errors.Join(legacyErr, i.restorePreviousService(tx.Previous, previousPath, recovery, current != nil))
}

func (i installation) restorePreviousService(previous *previousService, previousPath, recovery string, hasCurrent bool) error {
	if previous == nil {
		if !hasCurrent {
			return nil
		}
		service, err := i.manager.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer func() { _ = service.Close() }()
		if err := eventlog.Remove(serviceName); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return err
		}
		return service.Delete()
	}
	service, err := i.manager.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }()
	if err := service.UpdateConfig(previous.Config); err != nil {
		return err
	}
	readback, err := service.Config()
	if err != nil {
		return err
	}
	expected := previous.Config
	if readback.BinaryPathName != expected.BinaryPathName || readback.StartType != expected.StartType ||
		readback.DelayedAutoStart != expected.DelayedAutoStart || readback.SidType != expected.SidType {
		return errors.New("SCM did not restore the recorded service registration")
	}
	status, err := service.Query()
	if err != nil {
		return err
	}
	if previous.Active && status.State == svc.Stopped {
		if err := service.Start(); err != nil {
			return err
		}
		if err := waitService(service, svc.Running); err != nil {
			return err
		}
		status, err = service.Query()
		if err != nil {
			return err
		}
	}
	if !previous.Active && status.State != svc.Stopped {
		return command(recovery, "stop")
	}
	if previous.Active {
		return verifyRunningImage(status.ProcessId, previousPath)
	}
	return nil
}

func (i installation) uninstall() error {
	if err := i.recover(); err != nil {
		return err
	}
	return i.removeInstallation(nil)
}

func (i installation) removeInstallation(owner *msiOwner) error {
	active, err := i.snapshot()
	if err != nil {
		return err
	}
	if active != nil {
		path, _ := imagePath(active.Config.BinaryPathName)
		if !i.isVersionDirectory(filepath.Dir(path)) {
			return errors.New("uninstaller may only remove a service installed by this installer")
		}
		if owner != nil && filepath.Base(filepath.Dir(path)) != owner.Candidate {
			return errors.New("current service does not match the registered MSI installation")
		}
		if err := command(path, "uninstall"); err != nil {
			return err
		}
	}
	versions := filepath.Join(i.root, "versions")
	directories, err := os.ReadDir(versions)
	if err != nil && (owner == nil || !errors.Is(err, os.ErrNotExist)) {
		return err
	}
	for _, directory := range directories {
		path := filepath.Join(versions, directory.Name())
		if !directory.IsDir() || !versionName.MatchString(directory.Name()) {
			continue
		}
		if err := removePayload(path); err != nil {
			return err
		}
	}
	_ = os.Remove(versions)
	i.removeUIConfigBackups()
	// The uninstaller closes the helper before deleting its executable.
	if owner == nil {
		return i.removeLegacyFiles()
	}
	return nil
}

func removePayload(directory string) error {
	if err := verifyPath(directory, false); err != nil {
		return err
	}
	manifest := filepath.Join(directory, "payload.json")
	if _, err := os.Lstat(manifest); errors.Is(err, os.ErrNotExist) {
		// Removal may have completed before the installer was able to remove
		// its directory. Never touch another file without the manifest.
		for _, name := range append(slices.Clone(payloadFiles), presetFile) {
			if _, err := os.Lstat(filepath.Join(directory, name)); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("retain release without its manifest: %s", directory)
			}
		}
		_ = os.Remove(directory)
		return nil
	}
	if err := verifyPayloadFiles(directory, true); err != nil {
		return fmt.Errorf("retain unverified component directory %s: %w", directory, err)
	}
	for _, name := range append(slices.Clone(payloadFiles), presetFile) {
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Preserve files created outside the installer.
	for _, name := range []string{"mihomo", "third-party"} {
		_ = os.Remove(filepath.Join(directory, name))
	}
	if err := os.Remove(manifest); err != nil {
		return err
	}
	_ = os.Remove(directory)
	return nil
}

func (i installation) snapshot() (*previousService, error) {
	return i.snapshotSCM(true)
}

func (i installation) snapshotSCM(verify bool) (*previousService, error) {
	service, err := i.manager.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = service.Close() }()
	conf, err := service.Config()
	if err != nil {
		return nil, err
	}
	localSystem := strings.EqualFold(conf.ServiceStartName, "LocalSystem") || strings.EqualFold(conf.ServiceStartName, `NT AUTHORITY\SYSTEM`)
	if conf.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || !localSystem || conf.DisplayName != "Soha Network Service" {
		return nil, errors.New("existing SCM registration does not belong to Soha")
	}
	path, err := imagePath(conf.BinaryPathName)
	if err != nil {
		return nil, err
	}
	if verify {
		if err := i.ownedImage(path); err != nil {
			return nil, err
		}
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		status, err := service.Query()
		if err != nil {
			return nil, err
		}
		if status.State == svc.Running || status.State == svc.Stopped {
			result := &previousService{Config: conf, Active: status.State == svc.Running}
			if result.Active {
				if err := verifyRunningImage(status.ProcessId, path); err != nil {
					return nil, err
				}
			}
			if verify {
				result.Hash, err = fileDigest(path)
			}
			return result, err
		}
	}
	return nil, errors.New("service did not reach a stable state")
}

func verifyRunningImage(pid uint32, expected string) error {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(process) }()
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(process, 0, &buffer[0], &size); err != nil {
		return err
	}
	if !strings.EqualFold(windows.UTF16ToString(buffer[:size]), expected) {
		return errors.New("running service image differs from SCM registration")
	}
	return nil
}

func imagePath(commandLine string) (string, error) {
	args, err := windows.DecomposeCommandLine(commandLine)
	if err != nil || len(args) != 1 || !filepath.IsAbs(args[0]) ||
		strings.ContainsAny(args[0], `"/`) || !strings.EqualFold(filepath.Base(args[0]), serviceFile) ||
		filepath.Clean(args[0]) != args[0] {
		return "", errors.New("invalid service executable path")
	}
	if commandLine != args[0] && commandLine != `"`+args[0]+`"` {
		return "", errors.New("invalid service executable arguments or quoting")
	}
	return args[0], nil
}

func (i installation) ownedImage(path string) error {
	directory := filepath.Dir(path)
	if strings.EqualFold(directory, i.root) {
		return verifyPath(path, false)
	}
	if i.isVersionDirectory(directory) {
		return verifyPayload(directory)
	}
	if strings.HasPrefix(strings.ToLower(directory), strings.ToLower(i.root)+string(filepath.Separator)) {
		return errors.New("existing service has an unmanaged path under the current installation")
	}
	return verifyCustomLegacyImage(path)
}

func (i installation) isVersionDirectory(directory string) bool {
	return strings.EqualFold(filepath.Dir(directory), filepath.Join(i.root, "versions")) && versionName.MatchString(filepath.Base(directory))
}

func (i installation) writeTransaction(tx transaction) error {
	raw, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	return writeAtomic(i.transactionPath(), strings.NewReader(string(raw)))
}

func (i installation) transactionPath() string {
	return filepath.Join(i.private, "transaction.json")
}

func readPreset(directory string) (string, error) {
	path := filepath.Join(directory, presetFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if err := verifyPath(path, false); err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, 2049))
	if err != nil {
		return "", err
	}
	return validatedOrigin(strings.TrimSpace(string(raw)))
}

func command(executable, operation string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, operation)
	cmd.Dir = filepath.Dir(executable)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", operation, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func waitService(service *mgr.Service, wanted svc.State) error {
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == wanted {
			return nil
		}
	}
	return fmt.Errorf("SCM did not reach state %d", wanted)
}

func verifyPayload(directory string) error {
	return verifyPayloadFiles(directory, false)
}

func verifyPayloadFiles(directory string, allowRemoved bool) error {
	if err := verifyPath(directory, false); err != nil {
		return err
	}
	for _, name := range []string{"mihomo", "third-party", "payload.json"} {
		if err := verifyPath(filepath.Join(directory, name), false); err != nil {
			if allowRemoved && name != "payload.json" && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				continue
			}
			return err
		}
	}
	hashes, err := readPayloadManifest(directory)
	if err != nil {
		return err
	}
	for _, name := range payloadFiles {
		path := filepath.Join(directory, name)
		if err := verifyPath(path, false); err != nil {
			if allowRemoved && (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)) {
				continue
			}
			return err
		}
		if err := requireFileDigest(path, hashes[name]); err != nil {
			return err
		}
	}
	return nil
}

func readPayloadManifest(directory string) (map[string]string, error) {
	f, err := os.Open(filepath.Join(directory, "payload.json"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var hashes map[string]string
	if err := json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&hashes); err != nil {
		return nil, err
	}
	if len(hashes) != len(payloadFiles) {
		return nil, errors.New("invalid payload manifest")
	}
	return hashes, nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxInstallFileSize {
		return "", fmt.Errorf("%s is not a bounded regular file", path)
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", digest.Sum(nil)), nil
}

func verifyRegularFile(path string, maxSize int64) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxSize {
		return fmt.Errorf("%s is not a bounded regular file", path)
	}
	return nil
}

func requireFileDigest(path, expected string) error {
	actual, err := fileDigest(path)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("%s does not match its recorded SHA256", path)
	}
	return nil
}
