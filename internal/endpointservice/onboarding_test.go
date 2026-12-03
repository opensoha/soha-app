//go:build !windows

package endpointservice

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryOnboardingStore struct{ state endpointOnboardingState }

func (m *memoryOnboardingStore) Load() (endpointOnboardingState, error) { return m.state, nil }
func (m *memoryOnboardingStore) Save(state endpointOnboardingState) error {
	m.state = state
	return nil
}

func TestOnboardingResumesPairedEnrollmentAndRenewal(t *testing.T) {
	const runtimeID, requestID = "endpoint-fixture", "8d6983c3-de26-4a36-9259-ce0ac56cf972"
	const authorization, enrollmentToken = "fixture-authorization-opaque-012345678", "fixture-enrollment-token-opaque-123456"
	now := time.Now().UTC().Truncate(time.Second)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(7 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuer, issuer, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerPEM := onboardingCertPEM(issuerDER)
	clientRoots := x509.NewCertPool()
	clientRoots.AppendCertsFromPEM([]byte(issuerPEM))
	var origin, serverPEM string
	makeBundle := func(generation uint64, controlCSR, ingestCSR string) endpointCertificateBundle {
		t.Helper()
		expiry := now.Add(10 * time.Minute)
		if generation > 1 {
			expiry = now.Add(4 * time.Hour)
		}
		target := func(csrPEM, scope string, serial int64) endpointCertificateTarget {
			block, _ := pem.Decode([]byte(csrPEM))
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil || csr.CheckSignature() != nil {
				panic("test received an invalid CSR")
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: expiry,
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				URIs: []*url.URL{{Scheme: "spiffe", Host: "opensoha.local", Path: "/" + scope + "/endpoint/" + runtimeID}}}
			der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, csr.PublicKey, issuerKey)
			if err != nil {
				panic(err)
			}
			return endpointCertificateTarget{URL: origin, CAPEM: serverPEM, CertificatePEM: onboardingCertPEM(der)}
		}
		bundle := endpointCertificateBundle{RuntimeID: runtimeID, Generation: generation, ExpiresAt: expiry, IssuerCAPEM: issuerPEM,
			Control: target(controlCSR, "network-control", int64(generation)*10+1), Ingest: target(ingestCSR, "network-ingest", int64(generation)*10+2)}
		if generation == 1 {
			bundle.EnrollmentID, bundle.ChallengeID, bundle.EnrollmentToken = "enrollment-fixture", "challenge-fixture", enrollmentToken
		} else {
			overlap := now.Add(4 * time.Minute)
			bundle.OverlapExpiresAt = &overlap
		}
		return bundle
	}
	var initialBundle, renewedBundle endpointCertificateBundle
	var mu sync.Mutex
	var firstProof [3]string
	var exchanges, enrolls, renewals, controlConfirms, ingestConfirms int
	var corePromoted bool
	controlURL := "/api/network-control/v1/runtimes/" + runtimeID
	reply := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": data})
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodPost {
			t.Error("unexpected method")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		serial := int64(0)
		if len(r.TLS.PeerCertificates) > 0 {
			serial = r.TLS.PeerCertificates[0].SerialNumber.Int64()
		}
		switch r.URL.Path {
		case onboardingAPI + requestID + "/certificates":
			exchanges++
			var req struct{ Authorization, Challenge, ControlCSR, IngestCSR string }
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Authorization != authorization || serial != 0 {
				t.Error("certificate exchange credential mismatch")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			proof := [3]string{req.Challenge, req.ControlCSR, req.IngestCSR}
			if exchanges == 1 {
				firstProof = proof
				initialBundle = makeBundle(1, req.ControlCSR, req.IngestCSR)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if firstProof != proof {
				t.Error("resumed exchange changed its signed proof")
			}
			reply(w, initialBundle)
		case controlURL + "/enroll":
			enrolls++
			var message RuntimeMessage
			var payload EnrollmentRequest
			if serial != 11 || r.Header.Get("Authorization") != "Bearer "+enrollmentToken || json.NewDecoder(r.Body).Decode(&message) != nil ||
				json.Unmarshal(message.Payload, &payload) != nil || payload.DeviceID != "device-fixture" || payload.WireGuardPublicKey == "" {
				t.Error("runtime enrollment identity mismatch")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if enrolls == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			result, _ := json.Marshal(EnrollmentResult{Accepted: true, ReasonCode: "accepted", CredentialReference: "secretref:fixture"})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(RuntimeMessage{SchemaVersion: RuntimeSchemaVersion, MessageID: "enrollment-result-fixture", MessageType: MessageEnrollmentResult,
				ProducerID: "network-control", RuntimeID: runtimeID, RuntimeKind: "endpoint", OccurredAt: now, ExpiresAt: now.Add(time.Minute), Payload: result})
		case controlURL + "/endpoint-credentials:renew":
			renewals++
			var req struct{ IdempotencyKey, ControlCSR, IngestCSR string }
			if serial != 11 || json.NewDecoder(r.Body).Decode(&req) != nil || req.IdempotencyKey == "" || req.ControlCSR == firstProof[1] || req.IngestCSR == firstProof[2] {
				t.Error("renewal did not use the old control identity and two fresh keys")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			renewedBundle = makeBundle(2, req.ControlCSR, req.IngestCSR)
			reply(w, renewedBundle)
		case controlURL + "/endpoint-credentials:confirm":
			controlConfirms++
			if serial != 21 || r.ContentLength > 0 {
				t.Error("control did not confirm via the new installed scope")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/api/ingest/v1/endpoint-credentials:confirm":
			ingestConfirms++
			if serial != 22 || r.ContentLength > 0 {
				t.Error("ingest did not confirm via the new installed scope")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if ingestConfirms == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if !corePromoted {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/control-proof", "/ingest-proof":
			reply(w, serial)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientRoots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	origin, serverPEM = server.URL, onboardingCertPEM(server.Certificate().Raw)
	store := &memoryOnboardingStore{}
	directory := t.TempDir()
	verify := func(connection net.Conn) (onboardingPeer, error) {
		if connection == nil {
			return onboardingPeer{}, errors.New("untrusted process")
		}
		return onboardingPeer{sid: "S-1-5-21-700", executable: filepath.Join(directory, "soha-app.exe")}, nil
	}
	newService := func() *OnboardingService {
		t.Helper()
		s, err := newOnboardingService(store, directory, "fixture", "0.0.1", verify)
		if err != nil {
			t.Fatal(err)
		}
		s.publicHTTP = server.Client()
		return s
	}
	s := newService()
	conn, other := net.Pipe()
	t.Cleanup(func() { _ = conn.Close(); _ = other.Close() })
	input := OnboardingInput{Binding: OnboardingBinding{ServerOrigin: server.URL, UserID: "owner-fixture", SessionID: "session-fixture", DeviceID: "device-fixture"}}
	if _, err := s.handle(t.Context(), nil, OnboardingBegin, input); err == nil {
		t.Fatal("untrusted process prepared an enrollment")
	}
	if _, err := s.handle(t.Context(), conn, OnboardingBegin, input); err != nil {
		t.Fatal(err)
	}
	otherInput := input
	otherInput.Binding.UserID = "second-user"
	if _, err := s.handle(t.Context(), conn, OnboardingBegin, otherInput); err == nil {
		t.Fatal("another user could replace the protected binding")
	}
	input.RequestID, input.RuntimeID, input.RemoteStatus, input.Authorization = requestID, runtimeID, "approved", authorization
	if _, err := s.handle(t.Context(), conn, OnboardingAuthorize, input); err == nil || store.state.Authorization != authorization || store.state.Active {
		t.Fatal("first exchange did not persist the one-shot authorization before sending")
	}
	s = newService()
	input.RemoteStatus, input.Authorization = "issued", ""
	if _, err := s.handle(t.Context(), conn, OnboardingAuthorize, input); err == nil || store.state.Attempt.Bundle == nil || store.state.Authorization != "" || store.state.Active {
		t.Fatal("certificate exchange did not persist the resumable staged pair")
	}
	s = newService()
	input.RemoteStatus = "enrolled"
	if view, err := s.handle(t.Context(), conn, OnboardingAuthorize, input); err != nil || view.State != "enrolled" || store.state.Attempt.Bundle.EnrollmentToken != "" {
		t.Fatalf("enrollment replay did not finalize the protected state: %v", err)
	}
	config, active, err := s.ActiveConfig()
	if err != nil || !active {
		t.Fatalf("could not load enrolled configuration: %v", err)
	}
	control, _, err := config.ControlHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	ingest, err := config.IngestHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	assertSerial := func(client *http.Client, path string, serial string) {
		t.Helper()
		raw, err := endpointCredentialPost(t.Context(), client, server.URL+path, nil, http.StatusOK)
		if err != nil || !strings.Contains(string(raw), `"data":`+serial) {
			t.Fatalf("runtime transport did not use serial %s: %s (%v)", serial, raw, err)
		}
	}
	assertSerial(control, "/control-proof", "11")
	assertSerial(ingest, "/ingest-proof", "12")
	if err := s.MaintainCredentials(t.Context()); err != nil || store.state.Attempt.Bundle.Generation != 2 {
		t.Fatalf("could not activate next pair: %v", err)
	}
	assertSerial(control, "/control-proof", "21")
	assertSerial(ingest, "/ingest-proof", "22")
	if err := s.MaintainCredentials(t.Context()); err == nil || !store.state.ControlConfirmed || store.state.IngestConfirmed {
		t.Fatal("independent confirmation progress was lost")
	}
	s = newService()
	s.now = func() time.Time { return now.Add(5 * time.Minute) }
	if _, active, err := s.ActiveConfig(); active || !errors.Is(err, ErrEndpointCredentialsRecovery) || !s.RecoveryConfirmationPending() {
		t.Fatalf("restart after overlap did not pause data-plane activation: %v", err)
	}
	if err := s.MaintainCredentials(t.Context()); err == nil || !store.state.ControlConfirmed || store.state.IngestConfirmed || store.state.Attempt.Bundle.OverlapExpiresAt == nil {
		t.Fatal("recovery cleared its cutoff despite Core rejecting the missing confirmation")
	}
	mu.Lock()
	corePromoted = true
	mu.Unlock()
	s = newService()
	s.now = func() time.Time { return now.Add(5 * time.Minute) }
	if err := s.MaintainCredentials(t.Context()); err != nil || store.state.Attempt.Bundle.OverlapExpiresAt != nil {
		t.Fatalf("restarted service did not reconcile a lost final confirmation: %v", err)
	}
	if _, active, err := s.ActiveConfig(); err != nil || !active {
		t.Fatalf("confirmed generation was not reactivated: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if exchanges != 2 || enrolls != 2 || renewals != 1 || controlConfirms != 1 || ingestConfirms != 3 {
		t.Fatal("unexpected issuance, enrollment, or confirmation replay")
	}
}

func onboardingCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
