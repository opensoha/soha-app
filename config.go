package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	configVersion    = 1
	defaultServerURL = "http://127.0.0.1:8080"
)

type storedConfig struct {
	Version            int    `json:"version"`
	ServerURL          string `json:"serverUrl"`
	CredentialsBlocked bool   `json:"credentialsBlocked,omitempty"`
}

type configStore struct {
	path string
	mu   sync.Mutex
}

func newConfigStore(path string) *configStore {
	return &configStore{path: path}
}

func loadOrCreateDeviceID(path string) (string, error) {
	id, err := readDeviceID(path)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	token, err := randomToken(18)
	if err != nil {
		return "", fmt.Errorf("generate device id: %w", err)
	}
	id = "endpoint-" + strings.ReplaceAll(token, "_", "-")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("create device id directory: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".device-id-*")
	if err != nil {
		return "", fmt.Errorf("create device id: %w", err)
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	if err := file.Chmod(0o600); err != nil {
		return "", fmt.Errorf("protect device id: %w", err)
	}
	if _, err := file.WriteString(id + "\n"); err != nil {
		return "", fmt.Errorf("write device id: %w", err)
	}
	if err := file.Sync(); err != nil {
		return "", fmt.Errorf("sync device id: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close device id: %w", err)
	}
	if err := publishFile(file.Name(), path); errors.Is(err, os.ErrExist) {
		return readDeviceID(path)
	} else if err != nil {
		return "", fmt.Errorf("publish device id: %w", err)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return "", fmt.Errorf("sync device id directory: %w", err)
	}
	return id, nil
}

func readDeviceID(path string) (string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read device id: %w", err)
	}
	id := strings.TrimSpace(string(contents))
	if !validDeviceID(id) {
		return "", errors.New("saved device id is invalid")
	}
	return id, nil
}

func validDeviceID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for index, character := range id {
		alphanumeric := character >= '0' && character <= '9' || character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z'
		if (!alphanumeric && character != '.' && character != ':' && character != '-') || index == 0 && !alphanumeric {
			return false
		}
	}
	return true
}

func (s *configStore) Load() (storedConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	file, err := os.Open(s.path)
	if err != nil {
		return storedConfig{}, err
	}
	defer file.Close()

	decoder := json.NewDecoder(io.LimitReader(file, 4097))
	decoder.DisallowUnknownFields()
	var config storedConfig
	if err := decoder.Decode(&config); err != nil {
		return storedConfig{}, fmt.Errorf("decode app config: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return storedConfig{}, err
	}
	if config.Version != configVersion {
		return storedConfig{}, fmt.Errorf("unsupported app config version %d", config.Version)
	}
	normalized, err := normalizeServerURL(config.ServerURL)
	if err != nil {
		return storedConfig{}, err
	}
	config.ServerURL = normalized
	return config, nil
}

func (s *configStore) Save(serverURL string, credentialsBlocked bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	normalized, err := normalizeServerURL(serverURL)
	if err != nil {
		return err
	}
	payload, err := json.MarshalIndent(storedConfig{
		Version:            configVersion,
		ServerURL:          normalized,
		CredentialsBlocked: credentialsBlocked,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode app config: %w", err)
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create app config directory: %w", err)
	}
	temporary, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return fmt.Errorf("create temporary app config: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)

	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary app config: %w", err)
	}
	if _, err := temporary.Write(payload); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary app config: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary app config: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary app config: %w", err)
	}
	if err := replaceFile(temporaryPath, s.path); err != nil {
		return fmt.Errorf("replace app config: %w", err)
	}

	return syncDirectory(dir)
}

// Delete removes the user-level server override without touching installer
// presets, machine allocation state, or credentials belonging to the old
// server.
func (s *configStore) Delete() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.Remove(s.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("remove app config: %w", err)
	}
	return syncDirectory(filepath.Dir(s.path))
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("decode trailing app config data: %w", err)
	}
	return errors.New("app config contains multiple JSON values")
}

func normalizeServerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("server URL is invalid")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("server URL must use HTTP or HTTPS")
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("server URL must include a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errors.New("server URL must not contain credentials, query, or fragment")
	}
	if parsed.EscapedPath() != "" && parsed.EscapedPath() != "/" {
		return "", errors.New("server URL must not contain a path")
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("server URL contains an invalid port")
		}
	}
	if parsed.Scheme == "http" {
		ip := net.ParseIP(parsed.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return "", errors.New("remote server URLs must use HTTPS")
		}
	}

	parsed.Path = ""
	parsed.RawPath = ""
	return parsed.String(), nil
}
