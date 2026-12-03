package hostedalias

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testAlias = "abcd1234"

type memoryStore struct {
	mu      sync.Mutex
	state   State
	saves   int
	loadErr error
}

func (s *memoryStore) Load() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state, s.loadErr
}

func (s *memoryStore) Save(state State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = state
	s.saves++
	return nil
}

func (s *memoryStore) snapshot() (State, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state, s.saves
}

func TestResolveReusesCredentialAfterLostResponse(t *testing.T) {
	var (
		mu          sync.Mutex
		credentials []string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Credential string `json:"credential"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		credentials = append(credentials, request.Credential)
		attempt := len(credentials)
		mu.Unlock()

		if attempt == 1 {
			w.Header().Set("Content-Length", "64")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"alias":`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"alias": testAlias})
	}))
	defer server.Close()

	store := &memoryStore{}
	broker, err := newBroker(store, server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broker.Resolve(context.Background()); !errors.Is(err, ErrAllocatorUnavailable) {
		t.Fatalf("first resolve error = %v", err)
	}
	alias, err := broker.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if alias != testAlias {
		t.Fatalf("alias = %q", alias)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(credentials) != 2 {
		t.Fatalf("requests = %d", len(credentials))
	}
	if credentials[0] != credentials[1] {
		t.Fatal("retry changed credential")
	}
	if strings.Contains(credentials[0], " ") || len(credentials[0]) < 32 {
		t.Fatal("credential was not generated safely")
	}
}

func TestResolveSerializesConcurrentAllocation(t *testing.T) {
	var allocations atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allocations.Add(1)
		time.Sleep(10 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]string{"alias": testAlias})
	}))
	defer server.Close()

	store := &memoryStore{}
	broker, err := newBroker(store, server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	const callers = 12
	var wg sync.WaitGroup
	errorsCh := make(chan error, callers)
	aliases := make(chan string, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			alias, err := broker.Resolve(context.Background())
			errorsCh <- err
			aliases <- alias
		}()
	}
	wg.Wait()
	close(errorsCh)
	close(aliases)
	for err := range errorsCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	for alias := range aliases {
		if alias != testAlias {
			t.Fatalf("alias = %q", alias)
		}
	}
	if got := allocations.Load(); got != 1 {
		t.Fatalf("allocations = %d", got)
	}
	if _, saves := store.snapshot(); saves != 2 {
		t.Fatalf("saves = %d", saves)
	}
}

type failingRoundTripper struct {
	calls atomic.Int32
}

func (r *failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls.Add(1)
	return nil, errors.New("network must not be used")
}

func TestCachedWorksWithoutAllocatorOrNetwork(t *testing.T) {
	store := &memoryStore{state: State{Credential: strings.Repeat("a", 43), Alias: testAlias}}
	transport := &failingRoundTripper{}
	broker, err := newBroker(store, "", &http.Client{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	alias, err := broker.Cached()
	if err != nil {
		t.Fatal(err)
	}
	if alias != testAlias {
		t.Fatalf("alias = %q", alias)
	}
	if transport.calls.Load() != 0 {
		t.Fatal("Cached performed network I/O")
	}
}

func TestInvalidStateIsRejectedWithoutSaving(t *testing.T) {
	tests := []struct {
		name  string
		state State
	}{
		{name: "invalid credential", state: State{Credential: "not valid!"}},
		{name: "invalid alias", state: State{Credential: strings.Repeat("a", 43), Alias: "INVALID"}},
		{name: "invalid credential with alias", state: State{Credential: "bad", Alias: testAlias}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := &memoryStore{state: test.state}
			broker, err := New(store, "https://allocator.example")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := broker.Resolve(context.Background()); !errors.Is(err, ErrCorruptState) {
				t.Fatalf("Resolve error = %v", err)
			}
			if _, err := broker.Cached(); !errors.Is(err, ErrCorruptState) {
				t.Fatalf("Cached error = %v", err)
			}
			state, saves := store.snapshot()
			if saves != 0 {
				t.Fatalf("saves = %d", saves)
			}
			if state != test.state {
				t.Fatal("invalid state was changed")
			}
		})
	}
}

func TestNewRejectsUnsafeURLsAndResolveRejectsRedirects(t *testing.T) {
	store := &memoryStore{}
	for _, raw := range []string{
		"http://allocator.example",
		"https://user:pass@allocator.example",
		"https://allocator.example/?query=1",
		"https://allocator.example/?",
		"https://allocator.example/#fragment",
	} {
		if _, err := New(store, raw); !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("New(%q) error = %v", raw, err)
		}
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	broker, err := newBroker(store, server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broker.Resolve(context.Background()); !errors.Is(err, ErrAllocatorUnavailable) {
		t.Fatalf("redirect error = %v", err)
	}
}
