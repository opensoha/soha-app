//go:build windows

package endpointservice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/opensoha/soha-app/internal/authenticode"
	"golang.org/x/sys/windows"
)

const onboardingStatePurpose = "OpenSoha endpoint onboarding"

type windowsOnboardingStore struct {
	path, executable, publisher, anchor string
	versions                            string
	ownership                           *windowsRuntimeOwnership
}

func (w *windowsOnboardingStore) loadProtectedRecord() (endpointOnboardingState, error) {
	var state endpointOnboardingState
	ciphertext, err := readWindowsProtectedFile(w.path, 2<<20)
	if err != nil {
		return state, err
	}
	plain, err := unprotectSecret(ciphertext, onboardingStatePurpose)
	if err != nil {
		return state, err
	}
	defer clear(plain)
	if err := decodeStrict(plain, &state); err != nil {
		return endpointOnboardingState{}, errors.New("invalid protected endpoint onboarding record")
	}
	if state.hasOwner() && (!validSID(state.WindowsSID) || state.UnixUID != 0 ||
		!strings.EqualFold(state.Executable, w.executable) && !sameWindowsPackageLineage(state.Executable, w.executable, w.versions)) {
		return endpointOnboardingState{}, errors.New("protected enrollment does not belong to this Windows installation")
	}
	return state, nil
}

func (w *windowsOnboardingStore) Load() (endpointOnboardingState, error) {
	state, err := w.loadProtectedRecord()
	if err != nil {
		return state, err
	}
	if state.hasOwner() {
		if !strings.EqualFold(state.Executable, w.executable) {
			if err := verifyWindowsPublishedImage(state.Executable, w.publisher); err != nil {
				return endpointOnboardingState{}, fmt.Errorf("verify prior enrollment image: %w", err)
			}
		}
		w.anchor = state.Executable
		state.Executable = w.executable
		if state.Attempt.Bundle != nil {
			owner := managedRuntimeOwnership(w.publisher, state)
			w.ownership = &owner
		}
	}
	return state, nil
}

func (w *windowsOnboardingStore) Save(state endpointOnboardingState) error {
	nextAnchor := ""
	if state.hasOwner() {
		if !strings.EqualFold(state.Executable, w.executable) {
			return errors.New("protected enrollment owner does not match the current App")
		}
		nextAnchor = w.anchor
		if nextAnchor == "" {
			nextAnchor = state.Executable
		}
		// Keep the old on-disk executable binding valid for a package rollback.
		// The active service admits the currently registered App in memory.
		state.Executable = nextAnchor
	}
	owner := w.ownership
	if state.Attempt.Bundle != nil {
		current := managedRuntimeOwnership(w.publisher, state)
		owner = &current
	}
	if owner != nil {
		if err := rememberWindowsManagedRuntime(filepath.Dir(w.path), *owner); err != nil {
			return err
		}
	}
	plain, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer clear(plain)
	ciphertext, err := protectSecret(plain, onboardingStatePurpose)
	if err != nil {
		return err
	}
	if err := writeWindowsProtectedFile(w.path, ciphertext, true); err != nil {
		return err
	}
	w.anchor = nextAnchor
	w.ownership = owner
	return nil
}

func NewWindowsOnboardingService(publisherSHA256, serviceImage, version string) (*OnboardingService, error) {
	store, err := windowsEnrollmentStore(publisherSHA256, serviceImage)
	if err != nil {
		return nil, err
	}
	directory := filepath.Dir(store.path)
	if err := createWindowsOnboardingDirectory(directory); err != nil {
		return nil, err
	}
	return newOnboardingService(store, directory, store.publisher, version, func(conn net.Conn) (onboardingPeer, error) {
		return verifyWindowsOnboardingPeer(conn, store.executable, store.publisher)
	})
}

func windowsOnboardingDirectory() (string, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	return filepath.Join(programData, "OpenSohaEndpointOnboarding"), nil
}

func createWindowsOnboardingDirectory(directory string) error {
	path, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return err
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	if err := windows.CreateDirectory(path, &attrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return requireWindowsStateACL(directory, true)
}

func verifyWindowsOnboardingPeer(conn net.Conn, executable, publisher string) (onboardingPeer, error) {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return onboardingPeer{}, errors.New("endpoint onboarding requires a native Windows pipe")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(pipe.Fd()), &pid); err != nil || pid == 0 {
		return onboardingPeer{}, errors.New("endpoint onboarding could not determine the pipe process")
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return onboardingPeer{}, err
	}
	defer func() { _ = windows.CloseHandle(process) }()
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return onboardingPeer{}, err
	}
	defer func() { _ = token.Close() }()
	user, err := token.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return onboardingPeer{}, errors.New("endpoint onboarding could not determine the Windows SID")
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(pid, &session); err != nil || session == 0 || session != windows.WTSGetActiveConsoleSessionId() {
		return onboardingPeer{}, errors.New("endpoint onboarding requires an active desktop session")
	}
	name := make([]uint16, 32768)
	size := uint32(len(name))
	if err := windows.QueryFullProcessImageName(process, 0, &name[0], &size); err != nil || !strings.EqualFold(filepath.Clean(windows.UTF16ToString(name[:size])), executable) {
		return onboardingPeer{}, errors.New("endpoint onboarding requires the installed Soha App")
	}
	if err := verifyWindowsPublishedImage(executable, publisher); err != nil {
		return onboardingPeer{}, err
	}
	result, err := windows.WaitForSingleObject(process, 0)
	if err != nil || result != uint32(windows.WAIT_TIMEOUT) {
		return onboardingPeer{}, errors.New("endpoint onboarding App exited during verification")
	}
	return onboardingPeer{sid: user.User.Sid.String(), executable: executable}, nil
}

func verifyWindowsPublishedImage(executable, publisher string) error {
	if err := VerifyWindowsProtectedInstallPath(executable); err != nil {
		return err
	}
	wide, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return err
	}
	// Deny path replacement while WinVerifyTrust verifies the image and signer.
	image, err := windows.CreateFile(wide, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(image) }()
	signer, err := authenticode.Signer(executable)
	if err != nil || fmt.Sprintf("publisher:%x", signer.KeySHA256) != publisher {
		return errors.New("endpoint onboarding rejected the image publisher")
	}
	return nil
}

func DialOnboardingIPC(ctx context.Context) (net.Conn, error) {
	conn, err := dialIPC(ctx)
	if err != nil {
		return nil, err
	}
	if err := verifyHostedAliasPipeServer(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func onboardingRuntimeStatePath(parent, runtimeID string) string {
	digest := sha256.Sum256([]byte(runtimeID))
	return filepath.Join(parent, fmt.Sprintf("runtime-%x", digest))
}

func prepareOnboardingRuntimeState(parent, runtimeID string) (string, error) {
	path := onboardingRuntimeStatePath(parent, runtimeID)
	return path, ensureWindowsStateDirectory(path)
}

func (config Config) managedUIPresence() (*UIProcessPresence, error) {
	if _, err := os.Stat(config.UIExecutable); err != nil {
		return nil, err
	}
	return &UIProcessPresence{verify: func(connection net.Conn) error {
		peer, err := verifyWindowsOnboardingPeer(connection, config.UIExecutable, config.UICodeIdentity)
		if err != nil {
			return err
		}
		if peer.sid != config.AllowedUserSID {
			return errors.New("UI process does not match the enrolled desktop user")
		}
		return nil
	}}, nil
}
