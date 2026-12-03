//go:build windows

package main

import (
	"bytes"
	"debug/pe"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	msiPayloadRoot = "OpenSohaMSIPayload"
	msiOwnerFile   = "msi-active.json"
)

var msiGetProductInfoEx = windows.NewLazySystemDLL("msi.dll").NewProc("MsiGetProductInfoExW")

func runMSI(args []string) error {
	action, product, preset, err := parseMSICommand(args)
	if err != nil {
		return err
	}
	elevated, err := installerTokenElevated()
	if err != nil {
		return err
	}
	if action == "launch" && elevated {
		return errors.New("the desktop App must be launched without elevation")
	}
	if action != "launch" && !elevated {
		return errors.New("MSI installation actions require elevation")
	}
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return err
	}
	if err := verifyProgramFiles(programFiles); err != nil {
		return err
	}
	root := filepath.Join(programFiles, "OpenSoha", "Soha")
	i := installation{root: root, private: filepath.Join(root, ".install-state")}
	if action == "launch" {
		return i.launchMSI(programFiles)
	}
	var stage string
	if action == "msi-apply" {
		if err := verifyNativeArchitecture(); err != nil {
			return err
		}
		// The privileged helper runs from the MSI Binary table. Only its
		// product's fixed Program Files directory can supply payload files.
		stage, err = msiPayloadDirectory(programFiles, product)
		if err != nil {
			return err
		}
		if err := verifyPayload(stage); err != nil {
			return err
		}
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = manager.Disconnect() }()
	i.manager = manager

	// Refuse other installers and unknown services before creating Soha
	// state, then repeat the authorization under the shared installer lock.
	if action == "msi-apply" {
		if err := i.verifyMSIApplyOwnership(product); err != nil {
			return err
		}
		for _, directory := range []string{filepath.Dir(root), root, filepath.Join(root, "versions"), i.private} {
			if err := ensureDirectory(directory, directory == i.private); err != nil {
				return err
			}
		}
	} else {
		for _, directory := range []string{filepath.Dir(root), root, i.private} {
			err := verifyPath(directory, directory == i.private)
			if errors.Is(err, os.ErrNotExist) && (action == "msi-rollback" || action == "msi-remove") {
				owner, err := i.readMSIOwner()
				if err != nil || owner == nil {
					return err
				}
				return errors.New("active MSI installation is missing its protected state directory")
			}
			if err != nil {
				return err
			}
		}
		if err := verifyPath(filepath.Join(root, "versions"), false); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	mutex, err := lock(filepath.Join(i.private, "transaction.lock"))
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(mutex) }()

	switch action {
	case "msi-apply":
		return i.applyMSI(product, stage, preset)
	case "msi-commit":
		return i.commitMSI(product)
	case "msi-rollback":
		return i.rollbackMSI(product)
	case "msi-remove":
		return i.removeMSI(product)
	default:
		return errors.New("invalid MSI installer command")
	}
}

func parseMSICommand(args []string) (action, product, preset string, err error) {
	if len(args) == 1 && args[0] == "launch" {
		return "launch", "", "", nil
	}
	if len(args) < 2 || len(args) > 3 {
		return "", "", "", errors.New("invalid MSI installer arguments")
	}
	action = args[0]
	switch action {
	case "msi-apply":
		if len(args) == 3 && args[2] != "" {
			preset, err = validatedOrigin(args[2])
			if err != nil {
				return "", "", "", err
			}
		}
	case "msi-commit", "msi-rollback", "msi-remove":
		if len(args) != 2 {
			return "", "", "", errors.New("invalid MSI installer arguments")
		}
	default:
		return "", "", "", errors.New("invalid MSI installer command")
	}
	product, err = parseProductCode(args[1])
	return action, product, preset, err
}

func installerTokenElevated() (bool, error) {
	var elevated, size uint32
	token := windows.GetCurrentProcessToken()
	if err := windows.GetTokenInformation(token, windows.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &size); err != nil {
		return false, err
	}
	if size != 4 {
		return false, errors.New("invalid installer token elevation")
	}
	return elevated != 0, nil
}

func verifyNativeArchitecture() error {
	var process, machine uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &machine); err != nil {
		return err
	}
	nativeArchitecture := runtime.GOARCH == "amd64" && machine == pe.IMAGE_FILE_MACHINE_AMD64 ||
		runtime.GOARCH == "arm64" && machine == pe.IMAGE_FILE_MACHINE_ARM64
	if process != pe.IMAGE_FILE_MACHINE_UNKNOWN || !nativeArchitecture {
		return errors.New("MSI architecture must match native Windows architecture")
	}
	return nil
}

func verifyProgramFiles(path string) error {
	volume, err := localDriveRoot(path)
	if err != nil {
		return err
	}
	// The volume root can grant creation of unrelated top-level directories.
	// Each existing child in this installation path is checked separately.
	if err := verifyPathAccess(volume, installationWriteAccess&^(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA), false); err != nil {
		return err
	}
	for directory := path; !strings.EqualFold(directory, volume); directory = filepath.Dir(directory) {
		if err := verifyPath(directory, false); err != nil {
			return err
		}
	}
	return nil
}

func msiPayloadDirectory(programFiles, product string) (string, error) {
	stage := filepath.Join(programFiles, msiPayloadRoot, product)
	for _, path := range []string{filepath.Dir(stage), stage} {
		if err := verifyPath(path, false); err != nil {
			return "", err
		}
	}
	return stage, nil
}

func (i installation) launchMSI(programFiles string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	product, err := parseProductCode(filepath.Base(filepath.Dir(exe)))
	if err != nil {
		return err
	}
	stage, err := msiPayloadDirectory(programFiles, product)
	if err != nil {
		return err
	}
	if !strings.EqualFold(exe, filepath.Join(stage, helperFile)) {
		return errors.New("MSI shortcut is outside the registered product payload")
	}
	if err := verifyPath(exe, false); err != nil {
		return err
	}
	if err := verifyRegularFile(exe, maxInstallFileSize); err != nil {
		return err
	}
	versions := filepath.Join(i.root, "versions")
	for _, directory := range []string{filepath.Dir(i.root), i.root, versions} {
		if err := verifyPath(directory, false); err != nil {
			return err
		}
	}
	owner, err := i.readMSIOwner()
	if err != nil {
		return err
	}
	if owner == nil || owner.ProductCode != product {
		return errors.New("the shortcut does not belong to the active MSI installation")
	}
	directory := filepath.Join(versions, owner.Candidate)
	app := filepath.Join(directory, appFile)
	for _, path := range []string{directory, filepath.Join(directory, "payload.json"), app} {
		if err := verifyPath(path, false); err != nil {
			return err
		}
	}
	hashes, err := readPayloadManifest(directory)
	if err != nil {
		return err
	}
	if err := requireFileDigest(app, hashes[appFile]); err != nil {
		return err
	}
	if _, err := readPreset(directory); err != nil {
		return err
	}
	cmd := exec.Command(app)
	cmd.Dir = directory
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func (i installation) readMSIOwner() (*msiOwner, error) {
	path := filepath.Join(i.root, msiOwnerFile)
	if err := verifyPath(path, false); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return nil, err
	}
	var owner msiOwner
	if len(raw) > 4096 || json.Unmarshal(raw, &owner) != nil || !owner.valid() {
		return nil, errors.New("invalid MSI installation owner")
	}
	return &owner, nil
}

func (i installation) writeMSIOwner(owner *msiOwner) error {
	path := filepath.Join(i.root, msiOwnerFile)
	if owner == nil {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	raw, err := json.Marshal(owner)
	if err != nil {
		return err
	}
	return writeAtomic(path, bytes.NewReader(raw))
}

func (i installation) rejectMSIOwnership() error {
	owner, err := i.readMSIOwner()
	if err != nil {
		return err
	}
	tx, err := i.loadTransaction()
	if err != nil {
		return err
	}
	if owner != nil || tx != nil && tx.MSI != nil {
		return errors.New("use Windows Installer to maintain the existing Soha installation")
	}
	return nil
}

func (i installation) verifyMSIApplyOwnership(product string) error {
	for _, directory := range []string{filepath.Dir(i.root), i.root, filepath.Join(i.root, "versions"), i.private} {
		if err := verifyPath(directory, directory == i.private); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Older NSIS packages may have registered uninstall in either registry view.
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, legacyUninstallKey, registry.READ|view)
		if err == nil {
			_ = key.Close()
			return errors.New("uninstall the existing NSIS package before installing the MSI")
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, name := range []string{helperFile, "uninstall.exe", serviceFile} {
		if _, err := os.Lstat(filepath.Join(i.root, name)); err == nil {
			return errors.New("existing installation files require the NSIS uninstaller")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	owner, err := i.readMSIOwner()
	if err != nil {
		return err
	}
	if owner != nil && owner.ProductCode != product {
		// WiX removes the old product registration inside the rollback
		// window before invoking this helper. Unrelated MSI packages and
		// downgrades cannot claim a still-registered installation.
		installed, err := msiProductInstalled(owner.ProductCode)
		if err != nil {
			return err
		}
		if installed {
			return errors.New("another product is still registered for the current Soha MSI installation")
		}
	}
	tx, err := i.loadTransaction()
	if err != nil {
		return err
	}
	if tx != nil {
		if tx.MSI == nil {
			return errors.New("recover the existing NSIS installation before installing the MSI")
		}
		return nil
	}
	previous, err := i.snapshotSCM(false)
	if err != nil {
		return err
	}
	if owner == nil {
		if previous != nil {
			return errors.New("existing Soha service has no registered MSI owner")
		}
		return nil
	}
	if !i.matchesMSIService(owner, previous) {
		return errors.New("existing Soha service does not match the active MSI owner")
	}
	return nil
}

func (i installation) matchesMSIService(owner *msiOwner, service *previousService) bool {
	if owner == nil || service == nil {
		return owner == nil && service == nil
	}
	path, err := imagePath(service.Config.BinaryPathName)
	expected := filepath.Join(i.root, "versions", owner.Candidate, serviceFile)
	return err == nil && strings.EqualFold(path, expected)
}

func (i installation) validMSITransaction(tx transaction) bool {
	msi := tx.MSI
	return !tx.Committed && validProductCode(msi.ProductCode) && msi.PreviousOwner.valid() &&
		(msi.PreviousOwner == nil || msi.PreviousOwner.Candidate != tx.Candidate) && i.matchesMSIService(msi.PreviousOwner, tx.Previous)
}

func msiProductInstalled(product string) (bool, error) {
	if err := msiGetProductInfoEx.Find(); err != nil {
		return false, err
	}
	name, err := windows.UTF16PtrFromString(product)
	if err != nil {
		return false, err
	}
	property := windows.StringToUTF16("State")
	var value [2]uint16
	size := uint32(len(value))
	const machineContext = 4
	status, _, _ := msiGetProductInfoEx.Call(uintptr(unsafe.Pointer(name)), 0, machineContext,
		uintptr(unsafe.Pointer(&property[0])), uintptr(unsafe.Pointer(&value[0])), uintptr(unsafe.Pointer(&size)))
	switch windows.Errno(status) {
	case windows.ERROR_SUCCESS:
		switch windows.UTF16ToString(value[:]) {
		case "5":
			return true, nil
		case "1":
			return false, nil
		default:
			return false, errors.New("the Windows Installer returned an unknown product state")
		}
	case windows.ERROR_UNKNOWN_PRODUCT:
		return false, nil
	default:
		return false, fmt.Errorf("read Windows Installer machine registration: %w", windows.Errno(status))
	}
}

func (i installation) applyMSI(product, stage, preset string) error {
	if err := i.verifyMSIApplyOwnership(product); err != nil {
		return err
	}
	owner, err := i.recoverMSI()
	if err != nil {
		return err
	}
	if err := i.verifyMSIApplyOwnership(product); err != nil {
		return err
	}
	_, err = i.install(stage, preset, &msiTransaction{ProductCode: product, PreviousOwner: owner})
	return err
}

func (i installation) commitMSI(product string) error {
	owner, tx, err := i.readMSIState()
	if err != nil {
		return err
	}
	if tx == nil && owner != nil && owner.ProductCode == product {
		return nil
	}
	if tx == nil || tx.MSI.ProductCode != product || !tx.MSI.Ready {
		return errors.New("no prepared installation for this MSI product")
	}
	if err := i.publishMSIOwner(*tx); err != nil {
		return err
	}
	// Keep the journal and previous trust material until a later invocation.
	// The MSI engine can still request rollback if another commit action fails.
	return nil
}

func (i installation) publishMSIOwner(tx transaction) error {
	next := filepath.Join(i.root, "versions", tx.Candidate, serviceFile)
	if err := i.verifyCandidate(next); err != nil {
		return err
	}
	if err := verifyCommittedUIConfig(tx.UIConfig); err != nil {
		return err
	}
	installed, err := msiProductInstalled(tx.MSI.ProductCode)
	if err != nil {
		return err
	}
	if !installed {
		return errors.New("MSI product is missing its Windows Installer registration")
	}
	return i.writeMSIOwner(&msiOwner{ProductCode: tx.MSI.ProductCode, Candidate: tx.Candidate})
}

func (i installation) rollbackMSI(product string) error {
	tx, err := i.loadTransaction()
	if err != nil || tx == nil || tx.MSI == nil || tx.MSI.ProductCode != product {
		return err
	}
	owner, err := i.readMSIOwner()
	if err != nil {
		return err
	}
	if !tx.MSI.permitsOwner(owner, tx.Candidate) {
		return errors.New("installer transaction does not match the active MSI owner")
	}
	return i.recoverTransaction(*tx, false)
}

func (i installation) readMSIState() (*msiOwner, *transaction, error) {
	owner, err := i.readMSIOwner()
	if err != nil {
		return nil, nil, err
	}
	tx, err := i.loadTransaction()
	if err != nil {
		return nil, nil, err
	}
	if tx != nil && (tx.MSI == nil || !tx.MSI.permitsOwner(owner, tx.Candidate)) {
		return nil, nil, errors.New("installer transaction does not match the active MSI owner")
	}
	return owner, tx, nil
}

func (i installation) recoverMSI() (*msiOwner, error) {
	owner, tx, err := i.readMSIState()
	if err != nil || tx == nil {
		return owner, err
	}
	next := &msiOwner{ProductCode: tx.MSI.ProductCode, Candidate: tx.Candidate}
	published := sameMSIOwner(owner, next)
	if tx.MSI.Ready && !published && (owner == nil || owner.ProductCode != next.ProductCode) {
		// An interrupted first install or major upgrade may have registered
		// the new product before its commit helper could publish the owner.
		installed, err := msiProductInstalled(next.ProductCode)
		if err != nil {
			return nil, err
		}
		if installed {
			if err := i.publishMSIOwner(*tx); err != nil {
				return nil, err
			}
			published = true
		}
	}
	if err := i.recoverTransaction(*tx, published); err != nil {
		return nil, err
	}
	if published {
		return next, nil
	}
	return tx.MSI.PreviousOwner, nil
}

func (i installation) removeMSI(product string) error {
	owner, tx, err := i.readMSIState()
	if err != nil {
		return err
	}
	if owner == nil {
		if tx != nil && tx.MSI.ProductCode == product {
			return i.recoverTransaction(*tx, false)
		}
		return nil
	}
	if owner.ProductCode != product {
		return errors.New("product does not own the active MSI installation")
	}
	if tx != nil && tx.MSI.ProductCode != product {
		return errors.New("another MSI product has a pending installation")
	}
	owner, err = i.recoverMSI()
	if err != nil {
		return err
	}
	if owner == nil || owner.ProductCode != product {
		return errors.New("active MSI owner changed during recovery")
	}
	if err := i.removeInstallation(owner); err != nil {
		return err
	}
	return i.writeMSIOwner(nil)
}
