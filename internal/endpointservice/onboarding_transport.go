package endpointservice

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

type managedTransportPair struct {
	control, ingest *http.Transport
	expires         time.Time
}

type managedTransportSelector struct {
	mu       sync.Mutex
	pair     atomic.Pointer[managedTransportPair]
	released atomic.Bool
	guard    [2]func(*http.Transport) *http.Transport
}

func (s *managedTransportSelector) retire() {
	s.released.Store(true)
	if old := s.pair.Swap(nil); old != nil {
		old.control.CloseIdleConnections()
		old.ingest.CloseIdleConnections()
	}
}

func (s *managedTransportSelector) expiry() time.Time {
	if pair := s.pair.Load(); pair != nil {
		return pair.expires
	}
	return time.Time{}
}

type managedEndpointTransport struct {
	selector *managedTransportSelector
	ingest   bool
}

func buildManagedTransportPair(material endpointCredentialAttempt, runtimeID string, now time.Time) (*managedTransportPair, error) {
	bundle := material.Bundle
	c, _, err := endpointMTLSClient([]byte(bundle.Control.CertificatePEM), material.Keys.ControlKeyPEM, []byte(bundle.Control.CAPEM), bundle.Control.ServerName, "network-control", runtimeID, now)
	if err != nil {
		return nil, err
	}
	i, _, err := endpointMTLSClient([]byte(bundle.Ingest.CertificatePEM), material.Keys.IngestKeyPEM, []byte(bundle.Ingest.CAPEM), bundle.Ingest.ServerName, "network-ingest", runtimeID, now)
	if err != nil {
		return nil, err
	}
	expires := bundle.ExpiresAt
	if bundle.OverlapExpiresAt != nil && bundle.OverlapExpiresAt.Before(expires) {
		expires = *bundle.OverlapExpiresAt
	}
	return &managedTransportPair{control: c.Transport.(*http.Transport), ingest: i.Transport.(*http.Transport), expires: expires}, nil
}

func (s *managedTransportSelector) install(pair *managedTransportPair) {
	s.mu.Lock()
	if s.guard[0] != nil {
		pair.control = s.guard[0](pair.control)
	}
	if s.guard[1] != nil {
		pair.ingest = s.guard[1](pair.ingest)
	}
	old := s.pair.Swap(pair)
	s.mu.Unlock()
	if old != nil {
		old.control.CloseIdleConnections()
		old.ingest.CloseIdleConnections()
	}
}

func (s *managedTransportSelector) confirmed(expires time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.pair.Load(); old != nil {
		pair := *old
		pair.expires = expires
		s.pair.Store(&pair)
	}
}

func (t *managedEndpointTransport) attach(wrap func(*http.Transport) *http.Transport) {
	s := t.selector
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.pair.Load()
	pair := *old
	if t.ingest {
		s.guard[1] = wrap
		pair.ingest = wrap(pair.ingest)
		old.ingest.CloseIdleConnections()
	} else {
		s.guard[0] = wrap
		pair.control = wrap(pair.control)
		old.control.CloseIdleConnections()
	}
	s.pair.Store(&pair)
}

func (t *managedEndpointTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	pair := t.selector.pair.Load()
	if pair == nil || !pair.expires.After(time.Now()) {
		return nil, errors.New("endpoint credentials require recovery")
	}
	if t.ingest {
		return pair.ingest.RoundTrip(r)
	}
	return pair.control.RoundTrip(r)
}

func (t *managedEndpointTransport) CloseIdleConnections() {
	if pair := t.selector.pair.Load(); pair != nil {
		if t.ingest {
			pair.ingest.CloseIdleConnections()
		} else {
			pair.control.CloseIdleConnections()
		}
	}
}
