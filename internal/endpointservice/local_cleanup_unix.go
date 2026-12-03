//go:build darwin || linux

package endpointservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

var (
	unixManagedRuntimeDirectory   = regexp.MustCompile(`^runtime-[0-9a-f]{64}$`)
	unixCredentialTemporaryFile   = regexp.MustCompile(`^\.` + regexp.QuoteMeta(unixOnboardingFilename+unixRecordTemporaryMarker) + `[0-9]+$`)
	unixLegacyRecordTemporaryFile = regexp.MustCompile(`^\.managed-[0-9]+$`)
)

// NewUnixEndpointDisable uses the managed daemon's selected desktop identity.
// Only the platform peer verifier can authorize this action.
func NewUnixEndpointDisable(onboarding *OnboardingService, uid uint32) *EndpointLocalCleanup {
	return &EndpointLocalCleanup{
		authorize: func(connection net.Conn) error {
			peer, err := onboarding.verifyPeer(connection)
			if err != nil || peer.uid != uid || peer.sid != "" || !filepath.IsAbs(peer.executable) {
				return onboardingError("endpoint_onboarding_untrusted_app")
			}
			return nil
		},
		run: func(ctx context.Context, manager *Manager) error {
			var live *AdmissionManager
			if manager != nil {
				live = manager.options.Admission
			}
			return cleanUnixManagedEndpoint(ctx, onboarding.directory, uid, live, false)
		},
	}
}

// CleanupUnixManagedEndpoint removes the machine's locally owned network state
// after the administrator has stopped the managed daemon.
func CleanupUnixManagedEndpoint(ctx context.Context, directory string, uid uint32) error {
	return cleanUnixManagedEndpoint(ctx, directory, uid, nil, true)
}

func cleanUnixManagedEndpoint(ctx context.Context, directory string, uid uint32, live *AdmissionManager, uninstall bool) error {
	if os.Geteuid() != 0 || !validOnboardingPeerID("", uid) {
		return os.ErrPermission
	}
	if err := verifyUnixCleanupDirectory(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !unixManagedRuntimeDirectory.MatchString(entry.Name()) {
			continue
		}
		runtimeDirectory := filepath.Join(directory, entry.Name())
		if err := verifyUnixCleanupDirectory(runtimeDirectory); err != nil {
			return err
		}
		if live != nil && live.path == filepath.Join(runtimeDirectory, eapStateFilename) {
			err = live.cleanLocalAdmission(ctx)
		} else {
			err = CleanupUnixAdmission(ctx, runtimeDirectory, "", uid)
		}
		if err != nil {
			return fmt.Errorf("clean managed admission: %w", err)
		}
		if uninstall {
			if err := removeUnixCleanupSecret((Config{StateDirectory: runtimeDirectory, AllowedUserUID: &uid}).PrivateKeyPath()); err != nil {
				return err
			}
		}
	}
	if uninstall {
		for _, entry := range entries {
			if err := cleanUnixCredentialScratch(filepath.Join(directory, entry.Name())); err != nil {
				return err
			}
		}
		return removeUnixCleanupSecret(filepath.Join(directory, unixOnboardingFilename))
	}
	return nil
}

func cleanUnixCredentialScratch(path string) error {
	name := filepath.Base(path)
	if unixCredentialTemporaryFile.MatchString(name) {
		return removeUnixCleanupSecret(path)
	}
	if !unixLegacyRecordTemporaryFile.MatchString(name) {
		return nil
	}
	if err := verifyUnixCleanupSecret(path); err != nil {
		return err
	}
	raw, err := readFileBounded(path, unixOnboardingRecordLimit, true)
	if err != nil {
		return err
	}
	defer clear(raw)
	if legacyUnixCredentialScratch(raw) {
		return removeUnixCleanupSecret(path)
	}
	return nil
}

func legacyUnixCredentialScratch(raw []byte) bool {
	// The legacy credentials writer emitted binding first, even if the write
	// was interrupted. The alias and desktop writers use different encodings.
	return bytes.HasPrefix(raw, []byte(`{"binding":`))
}

// CleanupUnixAdmission uses a protected EAP ownership journal and the native
// system's ownership checks. No grant, session or control server is involved.
func CleanupUnixAdmission(ctx context.Context, directory, deviceID string, uid uint32) error {
	if os.Geteuid() != 0 || !validOnboardingPeerID("", uid) {
		return os.ErrPermission
	}
	if err := verifyUnixCleanupDirectory(directory); err != nil {
		return err
	}
	path := filepath.Join(directory, eapStateFilename)
	if err := verifyUnixCleanupSecret(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	raw, err := readFileBounded(path, 256<<10, true)
	if err != nil {
		return err
	}
	manager := &AdmissionManager{path: path, now: time.Now}
	if err := manager.loadState(raw, deviceID); err != nil {
		return err
	}
	manager.system, err = NewNativeEAPSystem(Config{StateDirectory: directory, DeviceID: manager.state.DeviceID, AllowedUserUID: &uid})
	if err != nil {
		return err
	}
	return manager.cleanLocalAdmission(ctx)
}

func (manager *AdmissionManager) cleanLocalAdmission(ctx context.Context) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	// A profile can still use an earlier identity on its cleanup queue. Confirm
	// profile absence first and retain the selections for retry after a failure.
	for _, selection := range manager.state.Selections {
		if err := manager.removeOwnedSelection(ctx, selection); err != nil {
			return err
		}
	}
	if err := manager.cleanupWithRevocation(ctx, false); err != nil {
		return err
	}
	hasMaterial := len(manager.state.Selections) != 0 || manager.state.Active != nil || manager.state.Pending != nil
	for len(manager.state.Selections) > 0 {
		manager.detachSelection(0)
	}
	if manager.state.Active != nil || manager.state.Pending != nil {
		for _, identity := range []*eapIdentity{manager.state.Active, manager.state.Pending} {
			if identity != nil {
				manager.queueCleanup(EAPCleanup{RequestID: identity.RequestID, Certificate: identity.Certificate})
			}
		}
		manager.state.Active, manager.state.Pending = nil, nil
	}
	if hasMaterial {
		if err := manager.save(); err != nil {
			return err
		}
	}
	if err := manager.cleanupWithRevocation(ctx, false); err != nil {
		return err
	}
	return manager.recoverArtifacts(ctx)
}

func verifyUnixCleanupDirectory(directory string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return os.ErrPermission
	}
	return verifyUnixCleanupParent(directory, 0o700)
}

func verifyUnixCleanupParent(path string, mode os.FileMode) error {
	if path != "/" {
		if err := verifyUnixCleanupParent(filepath.Dir(path), 0o755); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return verifyUnixRootDirectory(info, mode)
}

func verifyUnixCleanupSecret(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return os.ErrPermission
	}
	return nil
}

func removeUnixCleanupSecret(path string) error {
	if err := verifyUnixCleanupSecret(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncNativeJournalDirectory(filepath.Dir(path))
}
