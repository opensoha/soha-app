// Package hostedalias allocates and caches a machine-level hosted alias.
package hostedalias

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	allocationTimeout         = 4 * time.Second
	maxAllocatorResponseBytes = 4 << 10
	credentialBytes           = 32
)

var (
	// ErrInvalidConfiguration reports an unusable broker or allocator setting.
	ErrInvalidConfiguration = errors.New("hosted alias configuration is invalid")
	// ErrStoreUnavailable reports that the local allocation state cannot be used.
	ErrStoreUnavailable = errors.New("hosted alias state is unavailable")
	// ErrCorruptState reports invalid persisted state without exposing its contents.
	ErrCorruptState = errors.New("hosted alias state is corrupt")
	// ErrAllocatorUnavailable reports a failed allocation request.
	ErrAllocatorUnavailable = errors.New("hosted alias allocator is unavailable")
	// ErrNotAllocated reports that no alias has been cached yet.
	ErrNotAllocated = errors.New("hosted alias is not allocated")
)

var aliasPattern = regexp.MustCompile(`^[a-z0-9]{8}$`)

// State is the complete local allocation identity.
type State struct {
	Credential string `json:"credential"`
	Alias      string `json:"alias,omitempty"`
}

// Store persists the allocation identity. Implementations own protection at rest.
type Store interface {
	Load() (State, error)
	Save(State) error
}

// Broker resolves one stable alias per credential.
type Broker struct {
	store        Store
	allocatorURL string
	client       *http.Client
	mu           sync.Mutex
}

// New creates a broker. An empty allocatorURL is allowed so a cached alias can
// still be read when allocation is not configured.
func New(store Store, allocatorURL string) (*Broker, error) {
	return newBroker(store, allocatorURL, nil)
}

func newBroker(store Store, allocatorURL string, client *http.Client) (*Broker, error) {
	if store == nil {
		return nil, ErrInvalidConfiguration
	}
	normalized, err := normalizeAllocatorURL(allocatorURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = defaultHTTPClient()
	} else {
		copied := *client
		if copied.Timeout == 0 {
			copied.Timeout = allocationTimeout
		}
		copied.CheckRedirect = rejectRedirects
		client = &copied
	}
	return &Broker{store: store, allocatorURL: normalized, client: client}, nil
}

// Resolve returns the cached alias or allocates it once. The credential is
// persisted before the allocator request so retries keep the same identity.
func (b *Broker) Resolve(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return "", err
	}
	state, err := b.loadState()
	if err != nil {
		return "", err
	}
	if state.Alias != "" {
		return state.Alias, nil
	}
	if b.allocatorURL == "" {
		return "", ErrAllocatorUnavailable
	}
	if state.Credential == "" {
		state.Credential, err = newCredential()
		if err != nil {
			return "", ErrAllocatorUnavailable
		}
		if err := b.store.Save(state); err != nil {
			return "", ErrStoreUnavailable
		}
	}

	alias, err := b.allocate(ctx, state.Credential)
	if err != nil {
		return "", err
	}
	state.Alias = alias
	if err := b.store.Save(state); err != nil {
		return "", ErrStoreUnavailable
	}
	return alias, nil
}

// Cached returns only the persisted alias and never performs network I/O.
func (b *Broker) Cached() (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	state, err := b.loadState()
	if err != nil {
		return "", err
	}
	if state.Alias == "" {
		return "", ErrNotAllocated
	}
	return state.Alias, nil
}

func (b *Broker) loadState() (State, error) {
	state, err := b.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{}, nil
		}
		return State{}, ErrStoreUnavailable
	}
	if state.Credential != "" && !validCredential(state.Credential) {
		return State{}, ErrCorruptState
	}
	if state.Alias != "" && !validAlias(state.Alias) {
		return State{}, ErrCorruptState
	}
	return state, nil
}

func (b *Broker) allocate(ctx context.Context, credential string) (string, error) {
	payload, err := json.Marshal(struct {
		Credential string `json:"credential"`
	}{Credential: credential})
	if err != nil {
		return "", ErrAllocatorUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, b.allocatorURL, bytes.NewReader(payload))
	if err != nil {
		return "", ErrAllocatorUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")

	response, err := b.client.Do(request)
	if err != nil {
		return "", ErrAllocatorUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxAllocatorResponseBytes+1))
		return "", ErrAllocatorUnavailable
	}
	if response.StatusCode != http.StatusOK {
		return "", ErrAllocatorUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAllocatorResponseBytes+1))
	if err != nil || len(body) > maxAllocatorResponseBytes {
		return "", ErrAllocatorUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var allocation struct {
		Alias string `json:"alias"`
	}
	if err := decoder.Decode(&allocation); err != nil {
		return "", ErrAllocatorUnavailable
	}
	if err := requireJSONEOF(decoder); err != nil || !validAlias(allocation.Alias) {
		return "", ErrAllocatorUnavailable
	}
	return allocation.Alias, nil
}

func normalizeAllocatorURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "#") {
		return "", ErrInvalidConfiguration
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" ||
		parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", ErrInvalidConfiguration
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return "", ErrInvalidConfiguration
		}
	}
	return parsed.String(), nil
}

func defaultHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{Transport: transport, Timeout: allocationTimeout, CheckRedirect: rejectRedirects}
}

func rejectRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newCredential() (string, error) {
	random := make([]byte, credentialBytes)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}

func validCredential(value string) bool {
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

func validAlias(alias string) bool {
	return aliasPattern.MatchString(alias)
}

func requireJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}
