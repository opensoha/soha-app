package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/opensoha/soha-app/internal/endpointservice"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	configurationSourceEnvironment = "environment"
	configurationSourceSaved       = "saved"
	configurationSourcePreset      = "preset"
	configurationSourceHosted      = "hosted"
	configurationSourceDefault     = "default"

	machineServerPresetFilename     = "app-server-url.txt"
	machineHostedAllocatorFilename  = "app-hosted-allocator-url.txt"
	hostedAllocationStateFilename   = "hosted-allocation.json"
	maxMachineConfigurationFileSize = 4 << 10
	hostedAllocationTimeout         = 4 * time.Second
	hostedAllocatorResponseLimit    = 4 << 10
	hostedAllocationCredentialBytes = 32

	hostedAllocationStatusResolved    = "resolved"
	hostedAllocationStatusUnassigned  = "unassigned"
	hostedAllocationStatusFailed      = "failed"
	hostedAllocationStatusUnavailable = "unavailable"
	hostedAllocationStatusDisabled    = "disabled"

	hostedAllocationAliasDomainSuffix = ".app.opensoha.com"
)

// hostedAllocatorURL is injected at build time for official packages. B2 must
// provide a real fixed HTTPS allocator endpoint before hosted onboarding is
// enabled; a placeholder value must not be shipped.
var hostedAllocatorURL string

var hostedAliasPattern = regexp.MustCompile(`^[a-z0-9]{8}$`)

// hostedAllocationStatus is safe to expose to the renderer. The allocation
// credential never leaves the machine-state port.
type hostedAllocationStatus struct {
	Status    string `json:"status"`
	Code      string `json:"code,omitempty"`
	Retryable bool   `json:"retryable,omitempty"`
	Alias     string `json:"alias,omitempty"`
}

type hostedAllocationState struct {
	Credential string `json:"credential"`
	Alias      string `json:"alias,omitempty"`
}

// machineAllocationStore is the App-side port for the machine-level
// allocation identity. Windows should provide it through a LocalSystem
// bootstrap IPC that reads/writes a protected machine directory. Tests inject
// a temporary directory implementation; production must not silently fall
// back to a user-writable or global secret file.
type machineAllocationStore interface {
	Load() (hostedAllocationState, error)
	Save(hostedAllocationState) error
}

var errMachineAllocationUnavailable = errors.New("machine allocation state is unavailable")

type unavailableMachineAllocationStore struct{}

func (unavailableMachineAllocationStore) Load() (hostedAllocationState, error) {
	return hostedAllocationState{}, errMachineAllocationUnavailable
}

func (unavailableMachineAllocationStore) Save(hostedAllocationState) error {
	return errMachineAllocationUnavailable
}

type fileMachineAllocationStore struct {
	path string
	mu   sync.Mutex
}

func newFileMachineAllocationStore(directory string) *fileMachineAllocationStore {
	return &fileMachineAllocationStore{path: filepath.Join(directory, hostedAllocationStateFilename)}
}

func (store *fileMachineAllocationStore) Load() (hostedAllocationState, error) {
	store.mu.Lock()
	defer store.mu.Unlock()

	file, err := os.Open(store.path)
	if err != nil {
		return hostedAllocationState{}, err
	}
	defer func() { _ = file.Close() }()
	decoder := json.NewDecoder(io.LimitReader(file, maxMachineConfigurationFileSize+1))
	decoder.DisallowUnknownFields()
	var state hostedAllocationState
	if err := decoder.Decode(&state); err != nil {
		return hostedAllocationState{}, fmt.Errorf("decode hosted allocation state: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return hostedAllocationState{}, err
	}
	return state, nil
}

func (store *fileMachineAllocationStore) Save(state hostedAllocationState) error {
	store.mu.Lock()
	defer store.mu.Unlock()

	payload, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode hosted allocation state: %w", err)
	}
	payload = append(payload, '\n')
	if err := writeProtectedFile(store.path, payload, 0o600); err != nil {
		return fmt.Errorf("write hosted allocation state: %w", err)
	}
	return nil
}

func writeProtectedFile(path string, payload []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dir, ".machine-state-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(payload); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := replaceFile(temporaryPath, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

type serverConfiguration struct {
	ServerURL          string
	Locked             bool
	Source             string
	CredentialsBlocked bool
	HostedAllocation   *hostedAllocationStatus
	HostedAllocatorURL string
	MachineAllocations machineAllocationStore
	PresetURL          string
}

type serverConfigurationInput struct {
	EnvironmentURL     string
	SavedConfig        *storedConfig
	PresetURL          string
	AllocatorURL       string
	MachineAllocations machineAllocationStore
	AllocatorClient    *http.Client
	Context            context.Context
	DefaultURL         string
}

func initialServerConfiguration(
	ctx context.Context,
	store *configStore,
	presetURL string,
	allocatorURL string,
	machineAllocations machineAllocationStore,
) serverConfiguration {
	input := serverConfigurationInput{
		EnvironmentURL:     os.Getenv("SOHA_SERVER_URL"),
		PresetURL:          presetURL,
		AllocatorURL:       allocatorURL,
		MachineAllocations: machineAllocations,
		Context:            ctx,
		DefaultURL:         defaultServerURL,
	}
	if config, err := store.Load(); err == nil {
		input.SavedConfig = &config
	}
	return resolveServerConfiguration(input)
}

func resolveServerConfiguration(input serverConfigurationInput) serverConfiguration {
	if input.DefaultURL == "" {
		input.DefaultURL = defaultServerURL
	}
	if raw := strings.TrimSpace(input.EnvironmentURL); raw != "" {
		result := serverConfiguration{
			ServerURL:          raw,
			Locked:             true,
			Source:             configurationSourceEnvironment,
			PresetURL:          input.PresetURL,
			HostedAllocatorURL: input.AllocatorURL,
			MachineAllocations: input.MachineAllocations,
		}
		if normalized, err := normalizeServerURL(raw); err == nil {
			result.ServerURL = normalized
			result.CredentialsBlocked = input.SavedConfig != nil &&
				input.SavedConfig.ServerURL == normalized &&
				input.SavedConfig.CredentialsBlocked
		}
		if input.AllocatorURL != "" {
			result.HostedAllocation = &hostedAllocationStatus{Status: hostedAllocationStatusDisabled}
		}
		return result
	}
	if input.SavedConfig != nil {
		return serverConfiguration{
			ServerURL:          input.SavedConfig.ServerURL,
			Source:             configurationSourceSaved,
			CredentialsBlocked: input.SavedConfig.CredentialsBlocked,
			PresetURL:          input.PresetURL,
			HostedAllocatorURL: input.AllocatorURL,
			MachineAllocations: input.MachineAllocations,
		}
	}
	if preset := strings.TrimSpace(input.PresetURL); preset != "" {
		normalized, err := normalizeServerURL(preset)
		if err == nil {
			return serverConfiguration{
				ServerURL:          normalized,
				Source:             configurationSourcePreset,
				PresetURL:          normalized,
				HostedAllocatorURL: input.AllocatorURL,
				MachineAllocations: input.MachineAllocations,
			}
		}
	}
	if allocator := strings.TrimSpace(input.AllocatorURL); allocator != "" {
		ctx := input.Context
		if ctx == nil {
			ctx = context.Background()
		}
		var alias string
		status := hostedAllocationStatus{Status: hostedAllocationStatusUnassigned, Retryable: true}
		if input.MachineAllocations != nil {
			alias, status = allocateHostedAlias(ctx, input.MachineAllocations, input.AllocatorClient, allocator)
		}
		result := serverConfiguration{
			ServerURL:          input.DefaultURL,
			Source:             configurationSourceHosted,
			HostedAllocation:   &status,
			PresetURL:          input.PresetURL,
			HostedAllocatorURL: allocator,
			MachineAllocations: input.MachineAllocations,
		}
		if status.Status == hostedAllocationStatusResolved {
			result.ServerURL = hostedServerURL(alias)
		}
		return result
	}
	return serverConfiguration{
		ServerURL:          input.DefaultURL,
		Source:             configurationSourceDefault,
		PresetURL:          input.PresetURL,
		MachineAllocations: input.MachineAllocations,
	}
}

func loadMachineServerPreset(executableDir string) (string, error) {
	raw, err := readMachineConfigurationText(filepath.Join(executableDir, machineServerPresetFilename))
	if err != nil {
		return "", err
	}
	return normalizeServerURL(raw)
}

func loadHostedAllocatorConfiguration(executableDir string) (string, error) {
	raw := strings.TrimSpace(hostedAllocatorURL)
	if raw == "" {
		fileValue, err := readMachineConfigurationText(filepath.Join(executableDir, machineHostedAllocatorFilename))
		if err != nil {
			return "", err
		}
		raw = fileValue
	}
	return normalizeHostedAllocatorURL(raw)
}

func readMachineConfigurationText(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	stat, err := file.Stat()
	if err != nil {
		return "", err
	}
	if stat.Size() > maxMachineConfigurationFileSize {
		return "", errors.New("machine configuration file is too large")
	}
	contents, err := io.ReadAll(io.LimitReader(file, maxMachineConfigurationFileSize+1))
	if err != nil {
		return "", err
	}
	if len(contents) > maxMachineConfigurationFileSize {
		return "", errors.New("machine configuration file is too large")
	}
	contents = bytes.TrimPrefix(contents, []byte{0xef, 0xbb, 0xbf})
	value := strings.TrimSpace(string(contents))
	if value == "" {
		return "", errors.New("machine configuration file is empty")
	}
	return value, nil
}

func normalizeHostedAllocatorURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("hosted allocator URL is invalid")
	}
	if parsed.Scheme != "https" {
		return "", errors.New("hosted allocator URL must use HTTPS")
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("hosted allocator URL must include a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errors.New("hosted allocator URL must not contain credentials, query, or fragment")
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("hosted allocator URL contains an invalid port")
		}
	}
	return parsed.String(), nil
}

func allocateHostedAlias(
	ctx context.Context,
	store machineAllocationStore,
	client *http.Client,
	allocatorURL string,
) (string, hostedAllocationStatus) {
	if store == nil {
		alias, err := endpointservice.CallHostedAlias(ctx)
		if err != nil || !validHostedAlias(alias) {
			return "", hostedAllocationFailure("machine_allocation_unavailable", true)
		}
		return alias, hostedAllocationStatus{Status: hostedAllocationStatusResolved, Alias: alias}
	}
	if _, err := normalizeHostedAllocatorURL(allocatorURL); err != nil {
		return "", hostedAllocationFailure("hosted_allocator_invalid_configuration", false)
	}
	state, err := store.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", hostedAllocationFailure("machine_allocation_unavailable", false)
	}
	if validHostedAlias(state.Alias) {
		return state.Alias, hostedAllocationStatus{
			Status: hostedAllocationStatusResolved,
			Alias:  state.Alias,
		}
	}
	if !validAllocationCredential(state.Credential) {
		credential, err := newAllocationCredential()
		if err != nil {
			return "", hostedAllocationFailure("machine_allocation_credential_failed", true)
		}
		state.Credential = credential
		if err := store.Save(state); err != nil {
			return "", hostedAllocationFailure("machine_allocation_write_failed", true)
		}
	}
	alias, err := requestHostedAlias(ctx, client, allocatorURL, state.Credential)
	if err != nil {
		code := "hosted_allocator_unavailable"
		switch {
		case errors.Is(err, errHostedAllocatorRedirect):
			code = "hosted_allocator_redirect_refused"
		case errors.Is(err, errHostedAllocatorRejected):
			code = "hosted_allocator_rejected"
		case errors.Is(err, errHostedAllocatorInvalidAlias):
			code = "hosted_allocator_invalid_alias"
		}
		return "", hostedAllocationFailure(code, true)
	}
	state.Alias = alias
	if err := store.Save(state); err != nil {
		return "", hostedAllocationFailure("machine_allocation_write_failed", true)
	}
	return alias, hostedAllocationStatus{
		Status: hostedAllocationStatusResolved,
		Alias:  alias,
	}
}

func hostedAllocationFailure(code string, retryable bool) hostedAllocationStatus {
	return hostedAllocationStatus{
		Status:    hostedAllocationStatusFailed,
		Code:      code,
		Retryable: retryable,
	}
}

func newAllocationCredential() (string, error) {
	random := make([]byte, hostedAllocationCredentialBytes)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}

func validAllocationCredential(value string) bool {
	if len(value) < 32 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func validHostedAlias(alias string) bool {
	return hostedAliasPattern.MatchString(alias)
}

func hostedServerURL(alias string) string {
	return "https://" + alias + hostedAllocationAliasDomainSuffix
}

var (
	errHostedAllocatorRedirect     = errors.New("hosted allocator redirected")
	errHostedAllocatorRejected     = errors.New("hosted allocator rejected the request")
	errHostedAllocatorInvalidAlias = errors.New("hosted allocator returned an invalid alias")
)

type hostedAllocationRequest struct {
	DeviceAllocationCredential string `json:"deviceAllocationCredential"`
}

type hostedAllocationResponse struct {
	Alias string `json:"alias"`
}

func requestHostedAlias(
	ctx context.Context,
	client *http.Client,
	allocatorURL string,
	credential string,
) (string, error) {
	payload, err := json.Marshal(hostedAllocationRequest{DeviceAllocationCredential: credential})
	if err != nil {
		return "", err
	}
	if client == nil {
		client = newHostedAllocatorHTTPClient()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, allocatorURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode >= http.StatusMultipleChoices && response.StatusCode < http.StatusBadRequest {
		return "", errHostedAllocatorRedirect
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, hostedAllocatorResponseLimit))
		return "", errHostedAllocatorRejected
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, hostedAllocatorResponseLimit+1))
	decoder.DisallowUnknownFields()
	var allocation hostedAllocationResponse
	if err := decoder.Decode(&allocation); err != nil {
		return "", errHostedAllocatorInvalidAlias
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return "", errHostedAllocatorInvalidAlias
	}
	if !validHostedAlias(allocation.Alias) {
		return "", errHostedAllocatorInvalidAlias
	}
	return allocation.Alias, nil
}

func newHostedAllocatorHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{
		Transport: transport,
		Timeout:   hostedAllocationTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func applicationExecutableDir() string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	return filepath.Dir(executable)
}
