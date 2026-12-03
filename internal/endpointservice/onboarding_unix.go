//go:build darwin || linux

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
	"strconv"
	"syscall"

	"github.com/opensoha/soha-app/internal/hostedalias"
)

const unixOnboardingRecordLimit = 2 << 20
const unixOnboardingFilename = "credentials.json"
const unixRecordTemporaryMarker = ".tmp-"

// UnixManagedState creates the root-owned store without following user-writable
// or symlinked directories. Darwin callers use the canonical /private/var path.
func UnixManagedState(directory string) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return os.ErrPermission
	}
	return ensureUnixRootDirectory(directory, 0o700)
}

func ensureUnixRootDirectory(directory string, mode os.FileMode) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		if err := ensureUnixRootDirectory(filepath.Dir(directory), 0o755); err != nil {
			return err
		}
		if err := os.Mkdir(directory, mode); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err = os.Lstat(directory)
	}
	if err != nil {
		return err
	}
	if err := verifyUnixRootDirectory(info, mode); err != nil {
		return err
	}
	if directory != "/" {
		return ensureUnixRootDirectory(filepath.Dir(directory), 0o755)
	}
	return nil
}

func verifyUnixRootDirectory(info os.FileInfo, mode os.FileMode) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || !info.IsDir() || info.Mode().Perm()&0o022 != 0 ||
		mode == 0o700 && info.Mode().Perm()&0o077 != 0 {
		return os.ErrPermission
	}
	return nil
}

type unixOnboardingStore struct{ path string }

func readUnixRecord(path string, limit int64, value any) error {
	raw, err := readFileBounded(path, limit, true)
	if err != nil {
		return err
	}
	defer clear(raw)
	return decodeStrict(raw, value)
}

func writeUnixRecord(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(raw)
	if len(raw) > unixOnboardingRecordLimit {
		return errors.New("endpoint onboarding record exceeds its size limit")
	}
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, "."+filepath.Base(path)+unixRecordTemporaryMarker+"*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	_, writeErr := file.Write(raw)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncNativeJournalDirectory(directory)
}

func (store unixOnboardingStore) Load() (endpointOnboardingState, error) {
	var state endpointOnboardingState
	err := readUnixRecord(store.path, unixOnboardingRecordLimit, &state)
	return state, err
}

func (store unixOnboardingStore) Save(state endpointOnboardingState) error {
	return writeUnixRecord(store.path, state)
}

type unixAliasStore struct{ path string }

func (store unixAliasStore) Load() (hostedalias.State, error) {
	var state hostedalias.State
	err := readUnixRecord(store.path, 4096, &state)
	return state, err
}

func (store unixAliasStore) Save(state hostedalias.State) error {
	return writeUnixRecord(store.path, state)
}

// UnixManagedDesktopUID retains the selected desktop across daemon restarts.
// Only an initial macOS activation supplies a nonzero candidate.
func UnixManagedDesktopUID(directory string, candidate uint32) (uint32, error) {
	path := filepath.Join(directory, "desktop-uid.json")
	var uid uint32
	err := readUnixRecord(path, 64, &uid)
	if errors.Is(err, os.ErrNotExist) && validOnboardingPeerID("", candidate) {
		return candidate, writeUnixRecord(path, candidate)
	}
	if err != nil {
		return 0, err
	}
	if !validOnboardingPeerID("", uid) {
		return 0, errors.New("invalid protected desktop identity")
	}
	return uid, nil
}

func newUnixOnboardingService(directory, executable, identity, version, allocator string, uid uint32,
	verify func(net.Conn, uint32, string) (onboardingPeer, error)) (*OnboardingService, error) {
	if !validOnboardingPeerID("", uid) || !filepath.IsAbs(executable) || identity == "" {
		return nil, errors.New("managed endpoint requires an installed App and explicit desktop UID")
	}
	if err := UnixManagedState(directory); err != nil {
		return nil, err
	}
	service, err := newOnboardingService(unixOnboardingStore{filepath.Join(directory, unixOnboardingFilename)}, directory, identity, version,
		func(conn net.Conn) (onboardingPeer, error) { return verify(conn, uid, executable) })
	if err != nil {
		return nil, err
	}
	if service.state.WindowsSID != "" || service.state.RemovedSID != "" ||
		service.state.UnixUID != 0 && (service.state.UnixUID != uid || service.state.Executable != executable) ||
		service.state.RemovedUID != 0 && service.state.RemovedUID != uid {
		return nil, errors.New("stored endpoint belongs to another desktop identity")
	}
	service.alias, err = hostedalias.New(unixAliasStore{filepath.Join(directory, "hosted-alias.json")}, allocator)
	if err != nil {
		return nil, err
	}
	return service, nil
}

func DialOnboardingIPC(ctx context.Context) (net.Conn, error) { return dialIPC(ctx) }

func CallHostedAlias(ctx context.Context) (string, error) {
	connection, err := dialIPC(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = connection.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	request := IPCRequest{Version: IPCVersion, RequestID: randomID(), Action: "hosted_alias"}
	raw, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	if err := writeIPCFrame(connection, raw); err != nil {
		return "", err
	}
	raw, err = readIPCFrame(connection)
	if err != nil {
		return "", err
	}
	var response IPCResponse
	if decodeStrict(raw, &response) != nil || !response.OK || response.Version != IPCVersion ||
		response.RequestID != request.RequestID || response.HostedAlias == "" {
		return "", errors.New("managed hosted alias is unavailable")
	}
	return response.HostedAlias, nil
}

func prepareOnboardingRuntimeState(parent, runtimeID string) (string, error) {
	digest := sha256.Sum256([]byte(runtimeID))
	path := filepath.Join(parent, fmt.Sprintf("runtime-%x", digest))
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return "", os.ErrPermission
	}
	return path, nil
}

// UnixDesktopIPCIdentity is the numeric owner accepted by the Unix socket.
func UnixDesktopIPCIdentity(uid uint32) string { return strconv.FormatUint(uint64(uid), 10) }
