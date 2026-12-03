package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/opensoha/soha-app/internal/privatefile/privatefiletest"
)

func TestLoadMachineServerPreset(t *testing.T) {
	t.Run("plain UTF-8 override", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, machineServerPresetFilename), []byte("  https://soha.example.com/  \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := loadMachineServerPreset(dir)
		if err != nil || got != "https://soha.example.com" {
			t.Fatalf("preset = %q, %v", got, err)
		}
	})
	t.Run("BOM accepted", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, machineServerPresetFilename), []byte("\xef\xbb\xbfhttps://soha.example.com"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := loadMachineServerPreset(dir)
		if err != nil || got != "https://soha.example.com" {
			t.Fatalf("preset = %q, %v", got, err)
		}
	})
	for name, contents := range map[string]string{
		"remote HTTP": "http://soha.example.com",
		"credentials": "https://user:secret@soha.example.com",
		"path":        "https://soha.example.com/base",
		"query":       "https://soha.example.com?token=secret",
		"empty":       "\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, machineServerPresetFilename), []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := loadMachineServerPreset(dir); err == nil || got != "" {
				t.Fatalf("invalid preset accepted: %q, %v", got, err)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		if _, err := loadMachineServerPreset(t.TempDir()); !os.IsNotExist(err) {
			t.Fatalf("missing preset error = %v", err)
		}
	})
}

func TestHostedAllocatorConfigurationRequiresHTTPS(t *testing.T) {
	for _, raw := range []string{
		"http://allocator.example.com/allocate",
		"https://user:secret@allocator.example.com/allocate",
		"https://allocator.example.com/allocate?token=secret",
		"https://allocator.example.com/allocate#fragment",
		"",
	} {
		if _, err := normalizeHostedAllocatorURL(raw); err == nil {
			t.Fatalf("allocator URL accepted: %q", raw)
		}
	}
	got, err := normalizeHostedAllocatorURL("https://allocator.example.com/v1/device-allocations")
	if err != nil || got != "https://allocator.example.com/v1/device-allocations" {
		t.Fatalf("allocator URL = %q, %v", got, err)
	}
}

func TestResolveServerConfigurationPriority(t *testing.T) {
	saved := &storedConfig{Version: configVersion, ServerURL: "https://saved.example.com"}
	unreachable := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("allocator contacted when a higher-priority source exists")
	}))
	defer unreachable.Close()

	config := resolveServerConfiguration(serverConfigurationInput{
		EnvironmentURL: "https://environment.example.com",
		SavedConfig:    saved,
		PresetURL:      "https://preset.example.com",
		AllocatorURL:   unreachable.URL,
		DefaultURL:     defaultServerURL,
	})
	if config.ServerURL != "https://environment.example.com" || !config.Locked || config.Source != configurationSourceEnvironment {
		t.Fatalf("environment priority = %#v", config)
	}

	config = resolveServerConfiguration(serverConfigurationInput{
		SavedConfig:  saved,
		PresetURL:    "https://preset.example.com",
		AllocatorURL: unreachable.URL,
		DefaultURL:   defaultServerURL,
	})
	if config.ServerURL != "https://saved.example.com" || config.Source != configurationSourceSaved {
		t.Fatalf("saved priority = %#v", config)
	}

	config = resolveServerConfiguration(serverConfigurationInput{
		PresetURL:    "https://preset.example.com",
		AllocatorURL: unreachable.URL,
		DefaultURL:   defaultServerURL,
	})
	if config.ServerURL != "https://preset.example.com" || config.Source != configurationSourcePreset {
		t.Fatalf("preset priority = %#v", config)
	}

	config = resolveServerConfiguration(serverConfigurationInput{DefaultURL: defaultServerURL})
	if config.ServerURL != defaultServerURL || config.Source != configurationSourceDefault {
		t.Fatalf("development default = %#v", config)
	}
}

func TestResolveServerConfigurationUsesCachedHostedAliasWithoutNetwork(t *testing.T) {
	var requests atomic.Int32
	allocator := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer allocator.Close()
	store := newFileMachineAllocationStore(t.TempDir())
	if err := store.Save(hostedAllocationState{Credential: "credential-abcdefghijklmnopqrstuvwxyz", Alias: "k7m2x9b4"}); err != nil {
		t.Fatal(err)
	}
	config := resolveServerConfiguration(serverConfigurationInput{
		AllocatorURL:       allocator.URL,
		MachineAllocations: store,
		AllocatorClient:    allocator.Client(),
		DefaultURL:         defaultServerURL,
	})
	if config.ServerURL != "https://k7m2x9b4.app.opensoha.com" || config.Source != configurationSourceHosted ||
		config.HostedAllocation == nil || config.HostedAllocation.Status != hostedAllocationStatusResolved {
		t.Fatalf("hosted cached result = %#v", config)
	}
	if requests.Load() != 0 {
		t.Fatalf("allocator requests = %d, want 0 for a cached alias", requests.Load())
	}
}

func TestWriteProtectedMachineStateIsOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", hostedAllocationStateFilename)
	if err := writeProtectedFile(path, []byte("{\"credential\":\"first\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeProtectedFile(path, []byte("{\"credential\":\"second\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	privatefiletest.AssertOwnerOnly(t, path)
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "{\"credential\":\"second\"}\n" {
		t.Fatalf("replaced machine state = %q", payload)
	}
}

func TestAllocateHostedAliasFirstAllocationAndCache(t *testing.T) {
	var requests atomic.Int32
	var seenCredential string
	allocator := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected request: %s %v", request.Method, request.Header)
		}
		var payload hostedAllocationRequest
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		seenCredential = payload.DeviceAllocationCredential
		_, _ = io.WriteString(writer, `{"alias":"k7m2x9b4"}`)
	}))
	defer allocator.Close()
	store := newFileMachineAllocationStore(t.TempDir())

	alias, status := allocateHostedAlias(context.Background(), store, allocator.Client(), allocator.URL)
	if alias != "k7m2x9b4" || status.Status != hostedAllocationStatusResolved {
		t.Fatalf("allocation = %q, %#v", alias, status)
	}
	if !validAllocationCredential(seenCredential) {
		t.Fatalf("credential sent = %q", seenCredential)
	}
	state, err := store.Load()
	if err != nil || state.Credential != seenCredential || state.Alias != alias {
		t.Fatalf("stored state = %#v, %v", state, err)
	}

	alias, status = allocateHostedAlias(context.Background(), store, allocator.Client(), allocator.URL)
	if alias != "k7m2x9b4" || status.Status != hostedAllocationStatusResolved {
		t.Fatalf("cached allocation = %q, %#v", alias, status)
	}
	if requests.Load() != 1 {
		t.Fatalf("allocator requests = %d, want 1", requests.Load())
	}
	privatefiletest.AssertOwnerOnly(t, filepath.Join(filepath.Dir(store.path), hostedAllocationStateFilename))
}

func TestAllocateHostedAliasRetriesWithSameCredentialAfterLostResponse(t *testing.T) {
	store := newFileMachineAllocationStore(t.TempDir())
	var requests atomic.Int32
	var credentials []string
	allocator := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		var payload hostedAllocationRequest
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		credentials = append(credentials, payload.DeviceAllocationCredential)
		if requests.Load() == 1 {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(writer, `{"alias":"k7m2x9b4"}`)
	}))
	defer allocator.Close()

	alias, status := allocateHostedAlias(context.Background(), store, allocator.Client(), allocator.URL)
	if alias != "" || status.Status != hostedAllocationStatusFailed || !status.Retryable {
		t.Fatalf("first allocation = %q, %#v", alias, status)
	}
	state, err := store.Load()
	if err != nil || !validAllocationCredential(state.Credential) || state.Alias != "" {
		t.Fatalf("credential was not retained before retry: %#v, %v", state, err)
	}

	alias, status = allocateHostedAlias(context.Background(), store, allocator.Client(), allocator.URL)
	if alias != "k7m2x9b4" || status.Status != hostedAllocationStatusResolved {
		t.Fatalf("retry allocation = %q, %#v", alias, status)
	}
	if len(credentials) != 2 || credentials[0] != credentials[1] {
		t.Fatalf("credentials = %v, want the same machine credential on retry", credentials)
	}
}

func TestAllocateHostedAliasRejectsInvalidResponses(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"invalid alias": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"alias":"ABCDEFGH"}`)
		},
		"too short alias": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"alias":"k7m2x9b"}`)
		},
		"unknown field": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"alias":"k7m2x9b4","server":"https://evil.example.com"}`)
		},
		"redirect": func(writer http.ResponseWriter, _ *http.Request) {
			http.Redirect(writer, &http.Request{}, "https://evil.example.com", http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			allocator := httptest.NewTLSServer(handler)
			defer allocator.Close()
			client := allocator.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
			store := newFileMachineAllocationStore(t.TempDir())
			alias, status := allocateHostedAlias(context.Background(), store, client, allocator.URL)
			if alias != "" || status.Status != hostedAllocationStatusFailed {
				t.Fatalf("allocation = %q, %#v", alias, status)
			}
			state, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			if state.Alias != "" || !validAllocationCredential(state.Credential) {
				t.Fatalf("invalid response was cached: %#v", state)
			}
		})
	}
}

func TestAllocateHostedAliasRequiresMachineStatePort(t *testing.T) {
	alias, status := allocateHostedAlias(context.Background(), nil, nil, "https://allocator.example.com/allocate")
	if alias != "" || status.Status != hostedAllocationStatusFailed || status.Code != "machine_allocation_unavailable" {
		t.Fatalf("allocation without machine state = %q, %#v", alias, status)
	}
	alias, status = allocateHostedAlias(context.Background(), unavailableMachineAllocationStore{}, nil, "https://allocator.example.com/allocate")
	if alias != "" || status.Status != hostedAllocationStatusFailed || status.Code != "machine_allocation_unavailable" {
		t.Fatalf("allocation with unavailable machine state = %q, %#v", alias, status)
	}
}

func TestValidHostedAlias(t *testing.T) {
	for _, alias := range []string{"k7m2x9b4", "00000000", "abcdefgh"} {
		if !validHostedAlias(alias) {
			t.Fatalf("valid alias rejected: %q", alias)
		}
	}
	for _, alias := range []string{"", "k7m2x9b", "k7m2x9b44", "K7M2X9B4", "k7m2-9b4", "k7m2x9b_", "kkkkkkkk\n"} {
		if validHostedAlias(alias) {
			t.Fatalf("invalid alias accepted: %q", alias)
		}
	}
}

func TestFileMachineAllocationStoreRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hostedAllocationStateFilename)
	if err := os.WriteFile(path, []byte(`{"credential":"abcdefghijklmnopqrstuvwxyz123456","alias":"k7m2x9b4","secret":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newFileMachineAllocationStore(dir)
	if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown field error = %v", err)
	}
}
