//go:build windows

package endpointservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"github.com/opensoha/soha-app/internal/hostedalias"
	"golang.org/x/sys/windows"
)

const (
	hostedAliasPipe    = `\\.\pipe\OpenSoha.Soha.HostedAlias`
	hostedAliasPurpose = "OpenSoha hosted device allocation"
	hostedAliasTimeout = 4 * time.Second
)

type hostedAliasStore struct{ path string }

func (s hostedAliasStore) Load() (hostedalias.State, error) {
	var state hostedalias.State
	raw, err := readWindowsProtectedFile(s.path, 8192)
	if err != nil {
		return state, err
	}
	plain, err := unprotectSecret(raw, hostedAliasPurpose)
	if err != nil {
		return state, err
	}
	defer clear(plain)
	if err := decodeStrict(plain, &state); err != nil {
		return hostedalias.State{}, err
	}
	return state, nil
}

func (s hostedAliasStore) Save(state hostedalias.State) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer clear(raw)
	protected, err := protectSecret(raw, hostedAliasPurpose)
	if err != nil {
		return err
	}
	return writeWindowsProtectedFile(s.path, protected, true)
}

func hostedAliasStatePath() (string, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	directory := filepath.Join(programData, "OpenSohaHostedAlias")
	wpath, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return "", err
	}
	desc, err := windows.SecurityDescriptorFromString("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return "", err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: desc}
	if err := windows.CreateDirectory(wpath, &attrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return "", err
	}
	if err := requireWindowsStateACL(directory, true); err != nil {
		return "", err
	}
	return filepath.Join(directory, "allocation.dpapi"), nil
}

func hostedAliasAllocator(executable string, bakedURL string) (string, error) {
	if err := VerifyWindowsMigrationImage(executable); err != nil {
		return "", err
	}
	if bakedURL != "" {
		return bakedURL, nil
	}
	preset := filepath.Join(filepath.Dir(executable), "app-hosted-allocator-url.txt")
	if _, err := os.Lstat(preset); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	installer, _, _, err := windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
	if err != nil {
		return "", err
	}
	if err := verifyEAPExecutablePath(preset, installer); err != nil {
		return "", err
	}
	raw, err := readFileBounded(preset, 4096, false)
	return strings.TrimSpace(string(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))), err
}

// StartHostedAliasIPC is available both before and after network enrollment.
// Its separate local pipe exposes only the public alias. The service owns the
// fixed allocator target and the protected credential throughout the request.
func StartHostedAliasIPC(ctx context.Context, executable string, bakedURL string, logger *slog.Logger) error {
	allocator, err := hostedAliasAllocator(executable, bakedURL)
	if err != nil {
		return err
	}
	path, err := hostedAliasStatePath()
	if err != nil {
		return err
	}
	broker, err := hostedalias.New(hostedAliasStore{path: path}, allocator)
	if err != nil {
		return err
	}
	listener, err := winio.ListenPipe(hostedAliasPipe, &winio.PipeConfig{
		SecurityDescriptor: "O:SYG:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)",
		MessageMode:        true, OutputBufferSize: 256,
	})
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	go serveHostedAlias(ctx, listener, broker, logger)
	return nil
}

func serveHostedAlias(ctx context.Context, listener net.Listener, broker *hostedalias.Broker, logger *slog.Logger) {
	var retryAfter time.Time
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("hosted alias pipe listener stopped")
			}
			return
		}
		deadline := time.Now().Add(hostedAliasTimeout)
		_ = conn.SetDeadline(deadline)
		request, cancel := context.WithDeadline(ctx, deadline)
		alias, err := broker.Cached()
		if (err != nil || alias == "") && time.Now().After(retryAfter) {
			alias, err = broker.Resolve(request)
			if err != nil {
				retryAfter = time.Now().Add(2 * time.Second)
			}
		}
		if err != nil {
			alias = ""
		}
		cancel()
		_ = writeIPCFrame(conn, []byte(alias))
		_ = conn.Close()
	}
}

func CallHostedAlias(ctx context.Context) (string, error) {
	conn, err := winio.DialPipeContext(ctx, hostedAliasPipe)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := verifyHostedAliasPipeServer(conn); err != nil {
		return "", err
	}
	data, err := readIPCFrame(conn)
	if err != nil {
		return "", err
	}
	if len(data) != 8 {
		return "", errors.New("hosted alias unavailable")
	}
	return string(data), nil
}

func verifyHostedAliasPipeServer(connection net.Conn) error {
	pipe, ok := connection.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("hosted alias is unavailable outside the Windows pipe")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(pipe.Fd()), &pid); err != nil {
		return err
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()
	name, err := windows.UTF16PtrFromString("SohaNetworkService")
	if err != nil {
		return err
	}
	service, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(service) }()
	var status windows.SERVICE_STATUS_PROCESS
	var required uint32
	err = windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &required)
	if err != nil {
		return err
	}
	if status.CurrentState != windows.SERVICE_RUNNING || pid == 0 || pid != status.ProcessId {
		return fmt.Errorf("hosted alias pipe is outside the installed Soha Network Service")
	}
	return nil
}
