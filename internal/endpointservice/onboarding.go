package endpointservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/opensoha/soha-app/internal/hostedalias"
)

const onboardingAPI = "/api/v1/public/network-access/endpoint-onboarding/requests/"

const (
	OnboardingInspect         = "enroll_inspect"
	OnboardingBegin           = "enroll_begin"
	OnboardingAuthorize       = "enroll_authorize"
	OnboardingCancel          = "enroll_cancel"
	OnboardingUnenroll        = "unenroll"
	OnboardingReopen          = "enroll_reopen"
	OnboardingHandoffInspect  = "enroll_handoff_inspect"
	OnboardingHandoffComplete = "enroll_handoff_complete"
)

// OnboardingBinding is constructed by the native host. The service derives the
// desktop principal and executable independently from the OS transport.
type OnboardingBinding struct {
	ServerOrigin string `json:"serverOrigin"`
	UserID       string `json:"userId"`
	SessionID    string `json:"sessionId"`
	DeviceID     string `json:"deviceId"`
}

type OnboardingInput struct {
	Binding          OnboardingBinding `json:"binding"`
	RequestID        string            `json:"requestId,omitempty"`
	RuntimeID        string            `json:"runtimeId,omitempty"`
	RemoteStatus     string            `json:"remoteStatus,omitempty"`
	Authorization    string            `json:"authorization,omitempty"`
	Submitting       bool              `json:"submitting,omitempty"`
	Unblocked        bool              `json:"unblocked,omitempty"`
	HandoffChallenge string            `json:"handoffChallenge,omitempty"`
}

// OnboardingReceipt is native IPC data. Host HTTP responses use a separate
// status-only view, excluding identifiers used to resume the transaction.
type OnboardingReceipt struct {
	State                 string `json:"state"`
	RequestID             string `json:"requestId,omitempty"`
	RuntimeID             string `json:"runtimeId,omitempty"`
	WindowsSID            string `json:"windowsSid,omitempty"`
	UnixUID               uint32 `json:"unixUid,omitempty"`
	IdempotencyKey        string `json:"idempotencyKey,omitempty"`
	Challenge             string `json:"challenge,omitempty"`
	ControlKeyFingerprint string `json:"controlKeyFingerprint,omitempty"`
	IngestKeyFingerprint  string `json:"ingestKeyFingerprint,omitempty"`
	Submitted             bool   `json:"submitted,omitempty"`
	ResumeAuthorization   bool   `json:"resumeAuthorization,omitempty"`
	Active                bool   `json:"active,omitempty"`
}

type endpointCertificateTarget struct {
	URL            string `json:"url"`
	ServerName     string `json:"serverName"`
	CAPEM          string `json:"caPEM"`
	CertificatePEM string `json:"certificatePEM"`
}

type endpointCertificateBundle struct {
	RuntimeID        string                    `json:"runtimeId"`
	Generation       uint64                    `json:"generation"`
	ExpiresAt        time.Time                 `json:"expiresAt"`
	OverlapExpiresAt *time.Time                `json:"overlapExpiresAt,omitempty"`
	IssuerCAPEM      string                    `json:"issuerCAPEM"`
	Control          endpointCertificateTarget `json:"control"`
	Ingest           endpointCertificateTarget `json:"ingest"`
	EnrollmentID     string                    `json:"enrollmentId,omitempty"`
	ChallengeID      string                    `json:"challengeId,omitempty"`
	EnrollmentToken  string                    `json:"enrollmentToken,omitempty"`
}

type endpointCredentialAttempt struct {
	Keys   OnboardingKeys             `json:"keys"`
	Proof  OnboardingProof            `json:"proof"`
	Bundle *endpointCertificateBundle `json:"bundle,omitempty"`
}

type onboardingReleaseProof struct {
	RequestID string `json:"requestId"`
	RuntimeID string `json:"runtimeId"`
	Challenge string `json:"challenge"`
}

type endpointOnboardingState struct {
	Binding          OnboardingBinding          `json:"binding"`
	RemovedSID       string                     `json:"removedSid,omitempty"`
	RemovedUID       uint32                     `json:"removedUid,omitempty"`
	ReleasedRequest  *onboardingReleaseProof    `json:"releasedRequest,omitempty"`
	WindowsSID       string                     `json:"windowsSid"`
	UnixUID          uint32                     `json:"unixUid,omitempty"`
	Executable       string                     `json:"executable"`
	RequestID        string                     `json:"requestId,omitempty"`
	RuntimeID        string                     `json:"runtimeId,omitempty"`
	RemoteStatus     string                     `json:"remoteStatus,omitempty"`
	Authorization    string                     `json:"authorization,omitempty"`
	Submitted        bool                       `json:"submitted,omitempty"`
	Attempt          endpointCredentialAttempt  `json:"attempt"`
	Active           bool                       `json:"active"`
	Renewal          *endpointCredentialAttempt `json:"renewal,omitempty"`
	ControlConfirmed bool                       `json:"controlConfirmed,omitempty"`
	IngestConfirmed  bool                       `json:"ingestConfirmed,omitempty"`
}

type onboardingStore interface {
	Load() (endpointOnboardingState, error)
	Save(endpointOnboardingState) error
}

type onboardingPeer struct {
	sid, executable string
	uid             uint32
}

func validOnboardingPeerID(sid string, uid uint32) bool {
	if sid != "" {
		return uid == 0 && validSID(sid)
	}
	return uid > 0 && uid <= 2147483647
}

func (state endpointOnboardingState) hasOwner() bool {
	return state.WindowsSID != "" || state.UnixUID != 0
}

func (state endpointOnboardingState) wasRemovedBy(b OnboardingBinding, peer onboardingPeer) bool {
	return (state.RemovedSID != "" || state.RemovedUID != 0) &&
		state.RemovedSID == peer.sid && state.RemovedUID == peer.uid && sameOnboardingOwner(state.Binding, b)
}

// OnboardingService owns a single durable endpoint identity. IPC and renewal
// serialize changes to the same snapshot, including the verified pair.
type OnboardingService struct {
	mu                     sync.Mutex
	store                  onboardingStore
	state                  endpointOnboardingState
	verifyPeer             func(net.Conn) (onboardingPeer, error)
	publicHTTP             *http.Client
	alias                  *hostedalias.Broker
	directory              string
	publisher              string
	version                string
	changed                chan struct{}
	live                   *managedTransportSelector
	enrollmentCapabilities func(context.Context, Config) ([]string, error)
	now                    func() time.Time
}

func newOnboardingService(store onboardingStore, directory, publisher, version string, verifyPeer func(net.Conn) (onboardingPeer, error)) (*OnboardingService, error) {
	state, err := store.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if state.Active && !state.hasOwner() ||
		state.hasOwner() && (!validOnboardingPeerID(state.WindowsSID, state.UnixUID) || !state.Binding.valid() || !filepath.IsAbs(state.Executable) ||
			state.Active && (state.Attempt.Bundle == nil || !identifierPattern.MatchString(state.RuntimeID))) {
		return nil, errors.New("invalid protected endpoint onboarding state")
	}
	client := &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone(), Timeout: requestTimeout, CheckRedirect: rejectRedirect}
	return &OnboardingService{store: store, state: state, verifyPeer: verifyPeer, publicHTTP: client, directory: directory,
		publisher: publisher, version: version, changed: make(chan struct{}, 1), now: time.Now}, nil
}

func (b OnboardingBinding) valid() bool {
	origin, err := NormalizeOnboardingOrigin(b.ServerOrigin)
	return err == nil && origin == b.ServerOrigin && identifierPattern.MatchString(b.UserID) &&
		identifierPattern.MatchString(b.SessionID) && identifierPattern.MatchString(b.DeviceID)
}

func NormalizeOnboardingOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || len(raw) > 512 || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.ForceQuery || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.EscapedPath() != "" && parsed.EscapedPath() != "/" {
		return "", errors.New("endpoint onboarding requires a valid HTTPS origin")
	}
	host, port := strings.ToLower(parsed.Hostname()), parsed.Port()
	if port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, nil
}

func (state endpointOnboardingState) ownedBy(b OnboardingBinding, peer onboardingPeer) bool {
	sameExecutable := state.Executable == peer.executable
	if state.WindowsSID != "" {
		sameExecutable = strings.EqualFold(state.Executable, peer.executable)
	}
	return state.WindowsSID == peer.sid && state.UnixUID == peer.uid && sameExecutable && sameOnboardingOwner(state.Binding, b)
}

func (s *OnboardingService) save(state endpointOnboardingState) error {
	if err := s.store.Save(state); err != nil {
		return err
	}
	s.state = state
	return nil
}

func (s *OnboardingService) notifyChanged() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *OnboardingService) Changed() <-chan struct{} { return s.changed }

func (s *OnboardingService) SetEnrollmentCapabilities(resolve func(context.Context, Config) ([]string, error)) {
	s.enrollmentCapabilities = resolve
}

func (s *OnboardingService) BoundSID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Active {
		return s.state.WindowsSID
	}
	return ""
}

func (s *OnboardingService) awaitingDiagnostic() string {
	if !s.mu.TryLock() {
		return ""
	}
	defer s.mu.Unlock()
	if s.state.Active {
		return "endpoint_credentials_recovery_required"
	}
	return ""
}

func isOnboardingAction(action string) bool {
	switch action {
	case OnboardingInspect, OnboardingBegin, OnboardingAuthorize, OnboardingCancel, OnboardingUnenroll, OnboardingReopen,
		OnboardingHandoffInspect, OnboardingHandoffComplete:
		return true
	}
	return false
}

func onboardingError(code string) *IPCError {
	return &IPCError{Code: code, Message: "Endpoint onboarding could not complete"}
}

func (s *OnboardingService) hostedAlias(ctx context.Context, connection net.Conn) (string, error) {
	if s == nil || s.alias == nil {
		return "", onboardingError("machine_allocation_unavailable")
	}
	if _, err := s.verifyPeer(connection); err != nil {
		return "", onboardingError("endpoint_onboarding_untrusted_app")
	}
	alias, err := s.alias.Resolve(ctx)
	if err != nil {
		return "", onboardingError("machine_allocation_unavailable")
	}
	return alias, nil
}

func (s *OnboardingService) handle(ctx context.Context, conn net.Conn, action string, input OnboardingInput) (OnboardingReceipt, error) {
	if !input.Binding.valid() {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_invalid_session")
	}
	peer, err := s.verifyPeer(conn)
	if err != nil || !validOnboardingPeerID(peer.sid, peer.uid) || !filepath.IsAbs(peer.executable) {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_untrusted_app")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return OnboardingReceipt{}, err
	}
	state := s.state
	if action == OnboardingHandoffInspect || action == OnboardingHandoffComplete {
		return s.handleHandoff(action, input, peer)
	}
	if input.HandoffChallenge != "" {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_invalid_session")
	}
	if state.hasOwner() && !state.ownedBy(input.Binding, peer) {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_owner_conflict")
	}
	if state.ReleasedRequest != nil && state.Binding.ServerOrigin == input.Binding.ServerOrigin &&
		state.Binding.DeviceID == input.Binding.DeviceID && !state.wasRemovedBy(input.Binding, peer) {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_owner_conflict")
	}
	if action == OnboardingInspect {
		if state.wasRemovedBy(input.Binding, peer) {
			return OnboardingReceipt{State: "removed"}, nil
		}
		if state.Active && state.RemoteStatus == "enrolled" && (credentialRecoveryRequired(state.Attempt.Bundle, s.now()) || state.Attempt.Bundle.verify(state.Attempt.Keys, state.RuntimeID, s.now()) != nil) {
			receipt := state.receipt()
			receipt.State = "recovery_required"
			return receipt, nil
		}
		return state.receipt(), nil
	}
	if action == OnboardingReopen {
		if state.hasOwner() && state.RequestID != "" && input.Unblocked && input.RemoteStatus == "revoked" &&
			input.RequestID == state.RequestID && input.RuntimeID == state.RuntimeID {
			if err := s.save(endpointOnboardingState{}); err != nil {
				return OnboardingReceipt{}, err
			}
			s.retireLiveCredentials()
			s.notifyChanged()
			return OnboardingReceipt{State: StateAwaitingEnrollment}, nil
		}
		if !state.hasOwner() && state.wasRemovedBy(input.Binding, peer) {
			if err := s.save(endpointOnboardingState{}); err != nil {
				return OnboardingReceipt{}, err
			}
			return OnboardingReceipt{State: StateAwaitingEnrollment}, nil
		}
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_owner_conflict")
	}
	if action == OnboardingCancel || action == OnboardingUnenroll {
		if state.Active != (action == OnboardingUnenroll) || state.RequestID != input.RequestID || state.RuntimeID != input.RuntimeID ||
			state.Submitted && state.RequestID == "" || state.RequestID != "" && input.RemoteStatus != "removed" {
			return OnboardingReceipt{}, onboardingError("endpoint_onboarding_removal_unconfirmed")
		}
		if err := s.save(endpointOnboardingState{Binding: input.Binding, RemovedSID: peer.sid, RemovedUID: peer.uid,
			ReleasedRequest: state.releaseProof()}); err != nil {
			return OnboardingReceipt{}, err
		}
		if state.Active {
			s.retireLiveCredentials()
			s.notifyChanged()
		}
		return OnboardingReceipt{State: StateAwaitingEnrollment}, nil
	}
	if state.Active {
		if action == OnboardingBegin && input.RequestID == state.RequestID && input.RuntimeID == state.RuntimeID &&
			(input.RemoteStatus == "revoked" || input.RemoteStatus == "removed") && state.RemoteStatus != input.RemoteStatus {
			state.RemoteStatus = input.RemoteStatus
			if err := s.save(state); err != nil {
				return OnboardingReceipt{}, err
			}
			s.retireLiveCredentials()
			s.notifyChanged()
		}
		return state.receipt(), nil
	}
	if state.hasOwner() && state.Binding.SessionID != input.Binding.SessionID {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_session_changed")
	}
	if !state.hasOwner() {
		if state.wasRemovedBy(input.Binding, peer) {
			return OnboardingReceipt{}, onboardingError("endpoint_onboarding_owner_conflict")
		}
		if action != OnboardingBegin || input.RequestID != "" || input.RuntimeID != "" || input.Authorization != "" {
			return OnboardingReceipt{}, onboardingError("endpoint_onboarding_invalid_request")
		}
		attempt, err := newEndpointCredentialAttempt()
		if err != nil {
			return OnboardingReceipt{}, err
		}
		state = endpointOnboardingState{Binding: input.Binding, WindowsSID: peer.sid, UnixUID: peer.uid, Executable: peer.executable, Attempt: attempt}
		if err := s.save(state); err != nil {
			return OnboardingReceipt{}, err
		}
	}
	if input.RequestID != "" {
		if !identifierPattern.MatchString(input.RequestID) || !identifierPattern.MatchString(input.RuntimeID) ||
			state.RequestID != "" && (state.RequestID != input.RequestID || state.RuntimeID != input.RuntimeID) ||
			!validRemoteOnboardingStatus(input.RemoteStatus) {
			return OnboardingReceipt{}, onboardingError("endpoint_onboarding_invalid_request")
		}
		if action == OnboardingAuthorize {
			if (input.RemoteStatus != "approved" && input.RemoteStatus != "issued" && input.RemoteStatus != "enrolled") ||
				input.Authorization != "" && !validOnboardingToken(input.Authorization) {
				return OnboardingReceipt{}, onboardingError("endpoint_onboarding_invalid_authorization")
			}
			if state.Attempt.Bundle == nil && (state.Authorization == "" || input.Authorization != "" && input.RemoteStatus == "approved") {
				if input.Authorization == "" {
					return OnboardingReceipt{}, onboardingError("endpoint_onboarding_authorization_required")
				}
				state.Authorization = input.Authorization
			}
		} else if input.Authorization != "" {
			return OnboardingReceipt{}, onboardingError("endpoint_onboarding_invalid_authorization")
		}
		state.RequestID, state.RuntimeID, state.RemoteStatus = input.RequestID, input.RuntimeID, input.RemoteStatus
		state.Submitted = true
		if err := s.save(state); err != nil {
			return OnboardingReceipt{}, err
		}
	} else if action == OnboardingBegin && input.Submitting && !state.Submitted {
		state.Submitted = true
		if err := s.save(state); err != nil {
			return OnboardingReceipt{}, err
		}
	}
	if action == OnboardingAuthorize && state.RequestID != "" {
		if err := s.finishEnrollment(ctx); err != nil {
			var status *RuntimeHTTPError
			if errors.As(err, &status) && (status.StatusCode == http.StatusUnauthorized || status.Code == "endpoint_onboarding_authorization_unavailable") && s.state.Attempt.Bundle == nil && state.RemoteStatus == "approved" {
				return OnboardingReceipt{}, onboardingError("endpoint_onboarding_authorization_expired")
			}
			return OnboardingReceipt{}, onboardingError("endpoint_onboarding_enrollment_unconfirmed")
		}
	}
	return s.state.receipt(), nil
}

func (state endpointOnboardingState) releaseProof() *onboardingReleaseProof {
	if state.ReleasedRequest != nil {
		return state.ReleasedRequest
	}
	if state.RequestID == "" || state.RuntimeID == "" || !validOnboardingToken(state.Attempt.Proof.Challenge) {
		return nil
	}
	return &onboardingReleaseProof{RequestID: state.RequestID, RuntimeID: state.RuntimeID, Challenge: state.Attempt.Proof.Challenge}
}

// Called under the onboarding lock. The signed App presents the original
// installation proof to Core before completing the transfer locally.
func (s *OnboardingService) handleHandoff(action string, input OnboardingInput, peer onboardingPeer) (OnboardingReceipt, error) {
	if input.RemoteStatus != "" || input.Authorization != "" || input.Submitting || input.Unblocked ||
		(action == OnboardingHandoffInspect && (input.RequestID != "" || input.RuntimeID != "" || input.HandoffChallenge != "")) {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_invalid_session")
	}
	state := s.state
	proof := state.releaseProof()
	if proof == nil || state.Binding.ServerOrigin != input.Binding.ServerOrigin || state.Binding.DeviceID != input.Binding.DeviceID ||
		state.Binding.UserID == input.Binding.UserID {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_owner_conflict")
	}
	samePeer := state.ownedBy(state.Binding, peer)
	if !state.hasOwner() {
		samePeer = state.wasRemovedBy(state.Binding, peer)
	}
	if !samePeer {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_owner_conflict")
	}
	if action == OnboardingHandoffInspect {
		return OnboardingReceipt{RequestID: proof.RequestID, RuntimeID: proof.RuntimeID, Challenge: proof.Challenge}, nil
	}
	if input.RequestID != proof.RequestID || input.RuntimeID != proof.RuntimeID || input.HandoffChallenge != proof.Challenge {
		return OnboardingReceipt{}, onboardingError("endpoint_onboarding_owner_conflict")
	}
	if err := s.save(endpointOnboardingState{}); err != nil {
		return OnboardingReceipt{}, err
	}
	s.retireLiveCredentials()
	s.notifyChanged()
	return OnboardingReceipt{State: StateAwaitingEnrollment}, nil
}

func (s *OnboardingService) retireLiveCredentials() {
	if s.live != nil {
		s.live.retire()
	}
}

func validRemoteOnboardingStatus(status string) bool {
	switch status {
	case "pending", "approved", "issued", "enrolled", "rejected", "revoked", "removed", "expired":
		return true
	}
	return false
}

func (state endpointOnboardingState) receipt() OnboardingReceipt {
	status := state.RemoteStatus
	if state.Active && status == "enrolled" {
		status = "enrolled"
	} else if status == "" {
		status = StateAwaitingEnrollment
	}
	return OnboardingReceipt{State: status, RequestID: state.RequestID, RuntimeID: state.RuntimeID,
		WindowsSID: state.WindowsSID, UnixUID: state.UnixUID, IdempotencyKey: state.Attempt.Proof.Challenge, Challenge: state.Attempt.Proof.Challenge,
		ControlKeyFingerprint: state.Attempt.Proof.ControlKeyFingerprint, IngestKeyFingerprint: state.Attempt.Proof.IngestKeyFingerprint,
		Submitted: state.Submitted, ResumeAuthorization: state.Authorization != "" || !state.Active && state.Attempt.Bundle != nil, Active: state.Active}
}

func sameOnboardingOwner(a, b OnboardingBinding) bool {
	return a.ServerOrigin == b.ServerOrigin && a.UserID == b.UserID && a.DeviceID == b.DeviceID
}

func newEndpointCredentialAttempt() (endpointCredentialAttempt, error) {
	keys, err := NewOnboardingKeys()
	if err != nil {
		return endpointCredentialAttempt{}, err
	}
	proof, err := keys.Proof()
	return endpointCredentialAttempt{Keys: keys, Proof: proof}, err
}

func validOnboardingToken(token string) bool {
	return len(token) >= 32 && len(token) <= 4096 && !strings.ContainsAny(token, "\r\n\t ")
}

func (s *OnboardingService) finishEnrollment(ctx context.Context) error {
	state := s.state
	if state.Attempt.Bundle == nil {
		if !validOnboardingToken(state.Authorization) {
			return errors.New("endpoint enrollment authorization unavailable")
		}
		proof := state.Attempt.Proof
		body := struct {
			Authorization string `json:"authorization"`
			Challenge     string `json:"challenge"`
			ControlCSR    string `json:"controlCSR"`
			IngestCSR     string `json:"ingestCSR"`
		}{state.Authorization, proof.Challenge, proof.ControlCSR, proof.IngestCSR}
		bundle, err := exchangeEndpointCredentials(ctx, s.publicHTTP, state.Binding.ServerOrigin+onboardingAPI+state.RequestID+"/certificates", body)
		if err != nil {
			return err
		}
		if err := bundle.verify(state.Attempt.Keys, state.RuntimeID, s.now()); err != nil {
			return err
		}
		if bundle.Generation != 1 || bundle.OverlapExpiresAt != nil || !identifierPattern.MatchString(bundle.EnrollmentID) ||
			!identifierPattern.MatchString(bundle.ChallengeID) || !validOnboardingToken(bundle.EnrollmentToken) {
			return errors.New("endpoint enrollment receipt is invalid")
		}
		state.Attempt.Bundle = &bundle
		state.Authorization = ""
		if err := s.save(state); err != nil {
			return err
		}
	}
	config, err := s.config(state)
	if err != nil {
		return err
	}
	client, devicePublicKey, err := config.ControlHTTPClient()
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	var capabilities []string
	if s.enrollmentCapabilities != nil {
		capabilities, err = s.enrollmentCapabilities(ctx, config)
		if err != nil {
			return err
		}
	}
	control, err := NewControlClient(config.ControlURL, config.RuntimeID, client, 5*time.Minute, capabilities...)
	if err != nil {
		return err
	}
	privateKey, err := LoadOrCreatePrivateKey(config.PrivateKeyPath())
	if err != nil {
		return err
	}
	bundle := *state.Attempt.Bundle
	if _, err := control.Enroll(ctx, EnrollmentInput{EnrollmentID: bundle.EnrollmentID, ChallengeID: bundle.ChallengeID,
		DeviceID: config.DeviceID, DevicePublicKey: devicePublicKey, WireGuardPublicKey: privateKey.PublicKey().String(),
		ClientVersion: s.version, Token: bundle.EnrollmentToken}); err != nil {
		return err
	}
	bundle.EnrollmentToken, bundle.EnrollmentID, bundle.ChallengeID = "", "", ""
	state.Attempt.Bundle = &bundle
	state.Active, state.RemoteStatus = true, "enrolled"
	if err := s.save(state); err != nil {
		return err
	}
	s.notifyChanged()
	return nil
}

func exchangeEndpointCredentials(ctx context.Context, client *http.Client, url string, body any) (endpointCertificateBundle, error) {
	var result struct {
		Success bool                      `json:"success"`
		Data    endpointCertificateBundle `json:"data"`
	}
	raw, err := endpointCredentialPost(ctx, client, url, body, http.StatusOK)
	if err != nil {
		return result.Data, err
	}
	if decodeStrict(raw, &result) != nil || !result.Success {
		return endpointCertificateBundle{}, errors.New("invalid endpoint credential response")
	}
	return result.Data, nil
}

func endpointCredentialPost(ctx context.Context, client *http.Client, url string, body any, status int) ([]byte, error) {
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	return readRuntimeResponse(response, status)
}

func (bundle endpointCertificateBundle) verify(keys OnboardingKeys, runtimeID string, now time.Time) error {
	if runtimeID != bundle.RuntimeID || bundle.Generation == 0 || !bundle.ExpiresAt.After(now) {
		return errors.New("endpoint credential metadata is invalid")
	}
	for _, scope := range []struct {
		name   string
		target endpointCertificateTarget
		key    []byte
	}{{"network-control", bundle.Control, keys.ControlKeyPEM}, {"network-ingest", bundle.Ingest, keys.IngestKeyPEM}} {
		if _, err := runtimeOrigin(scope.target.URL); err != nil || !validEndpointServerName(scope.target.ServerName) {
			return fmt.Errorf("invalid endpoint %s TLS target", scope.name)
		}
		if err := VerifyOnboardingCertificate([]byte(scope.target.CertificatePEM), []byte(bundle.IssuerCAPEM), scope.key, scope.name, runtimeID, now); err != nil {
			return err
		}
		client, leaf, err := endpointMTLSClient([]byte(scope.target.CertificatePEM), scope.key, []byte(scope.target.CAPEM), scope.target.ServerName, scope.name, runtimeID, now)
		if err != nil {
			return err
		}
		client.CloseIdleConnections()
		if !bundle.ExpiresAt.Equal(leaf.NotAfter) {
			return errors.New("endpoint credential expiry does not match its certificate")
		}
	}
	return nil
}
