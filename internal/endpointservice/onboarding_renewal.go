package endpointservice

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

var ErrEndpointCredentialsRecovery = errors.New("endpoint credentials require recovery")

func validEndpointServerName(value string) bool {
	return len(value) <= 253 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\r\n\t /\\@?#[]") &&
		(!strings.Contains(value, ":") || net.ParseIP(value) != nil)
}

func (s *OnboardingService) config(state endpointOnboardingState) (Config, error) {
	bundle := state.Attempt.Bundle
	directory, err := prepareOnboardingRuntimeState(s.directory, state.RuntimeID)
	if err != nil {
		return Config{}, err
	}
	var uid *uint32
	if state.UnixUID != 0 {
		uid = &state.UnixUID
	}
	return Config{Version: serviceConfigVersion, RuntimeID: state.RuntimeID, DeviceID: state.Binding.DeviceID,
		AllowedUserSID: state.WindowsSID, AllowedUserUID: uid, UIExecutable: state.Executable, UICodeIdentity: s.publisher,
		NativeUIServerURL: state.Binding.ServerOrigin, NativeUIUserID: state.Binding.UserID,
		StrictAdmissionUILease: true,
		ControlURL:             bundle.Control.URL, IngestURL: bundle.Ingest.URL,
		StateDirectory: directory, managedCredentials: &state.Attempt}, nil
}

// ActiveConfig returns the one installed pair, or a recovery state when its
// validity or the bounded confirmation window has elapsed.
func (s *OnboardingService) ActiveConfig() (Config, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.state
	if !state.Active {
		return Config{}, false, nil
	}
	now := s.now()
	if state.RemoteStatus != "enrolled" || credentialRecoveryRequired(state.Attempt.Bundle, now) || state.Attempt.Bundle.verify(state.Attempt.Keys, state.RuntimeID, now) != nil {
		return Config{}, false, ErrEndpointCredentialsRecovery
	}
	config, err := s.config(state)
	if err != nil {
		return Config{}, false, err
	}
	pair, err := buildManagedTransportPair(state.Attempt, state.RuntimeID, now)
	if err != nil {
		return Config{}, false, err
	}
	s.live = &managedTransportSelector{}
	s.live.install(pair)
	config.managedTransport = s.live
	return config, true, nil
}

func credentialRecoveryRequired(bundle *endpointCertificateBundle, now time.Time) bool {
	return bundle == nil || !bundle.ExpiresAt.After(now) || bundle.OverlapExpiresAt != nil && !bundle.OverlapExpiresAt.After(now)
}

// RecoveryConfirmationPending keeps only credential confirmation available when
// the data plane is paused after the overlap deadline.
func (s *OnboardingService) RecoveryConfirmationPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.state
	return state.Active && state.RemoteStatus == "enrolled" && state.Attempt.Bundle.OverlapExpiresAt != nil &&
		state.Attempt.Bundle.ExpiresAt.After(s.now())
}

// MaintainCredentials runs against the installed credential snapshot. A
// generation change asks the supervisor to release both old transports and
// rebuild the runtime using the newly persisted pair.
func (s *OnboardingService) MaintainCredentials(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.state
	if !state.Active || state.RemoteStatus != "enrolled" || ctx.Err() != nil {
		return ctx.Err()
	}
	now, active := s.now(), state.Attempt.Bundle
	if !now.Before(active.ExpiresAt) {
		return ErrEndpointCredentialsRecovery
	}
	config, err := s.config(state)
	if err != nil {
		return err
	}
	config.managedTransport = s.live
	if active.OverlapExpiresAt != nil {
		if !now.Before(*active.OverlapExpiresAt) {
			// Core can already have committed both confirmations despite a lost
			// receipt. Only the dedicated confirmation calls may use this pair
			// while the ordinary runtime transport stays past its cutoff.
			config.managedTransport = nil
		}
		return s.confirmCredentials(ctx, state, config)
	}
	if state.Renewal == nil {
		control, err := tls.X509KeyPair([]byte(active.Control.CertificatePEM), state.Attempt.Keys.ControlKeyPEM)
		if err != nil || control.Leaf == nil {
			return ErrEndpointCredentialsRecovery
		}
		renewAt := active.ExpiresAt.Add(-active.ExpiresAt.Sub(control.Leaf.NotBefore) / 3)
		if now.Before(renewAt) {
			return nil
		}
		attempt, err := newEndpointCredentialAttempt()
		if err != nil {
			return err
		}
		state.Renewal = &attempt
		if err := s.save(state); err != nil {
			return err
		}
	}
	client, _, err := config.ControlHTTPClient()
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	proof := state.Renewal.Proof
	body := struct {
		IdempotencyKey string `json:"idempotencyKey"`
		ControlCSR     string `json:"controlCSR"`
		IngestCSR      string `json:"ingestCSR"`
	}{proof.Challenge, proof.ControlCSR, proof.IngestCSR}
	bundle, err := exchangeEndpointCredentials(ctx, client, credentialControlURL(config, "renew"), body)
	if err != nil {
		return err
	}
	if bundle.Generation != active.Generation+1 || !bundle.ExpiresAt.After(active.ExpiresAt) || bundle.OverlapExpiresAt == nil ||
		!bundle.OverlapExpiresAt.After(now) || bundle.OverlapExpiresAt.After(bundle.ExpiresAt) || bundle.EnrollmentID != "" || bundle.ChallengeID != "" || bundle.EnrollmentToken != "" {
		return errors.New("invalid endpoint credential renewal receipt")
	}
	if err := bundle.verify(state.Renewal.Keys, state.RuntimeID, s.now()); err != nil {
		return err
	}
	state.Attempt = *state.Renewal
	state.Attempt.Bundle = &bundle
	state.Renewal = nil
	state.ControlConfirmed, state.IngestConfirmed = false, false
	pair, err := buildManagedTransportPair(state.Attempt, state.RuntimeID, s.now())
	if err != nil {
		return err
	}
	if err := s.save(state); err != nil {
		return err
	}
	if s.live != nil && config.ControlURL == bundle.Control.URL && config.IngestURL == bundle.Ingest.URL {
		s.live.install(pair)
	} else {
		s.notifyChanged()
	}
	return nil
}

func credentialControlURL(config Config, action string) string {
	return strings.TrimRight(config.ControlURL, "/") + "/api/network-control/v1/runtimes/" + config.RuntimeID + "/endpoint-credentials:" + action
}

func (s *OnboardingService) confirmCredentials(ctx context.Context, state endpointOnboardingState, config Config) error {
	var errorsSeen error
	if !state.ControlConfirmed {
		client, _, err := config.ControlHTTPClient()
		if err == nil {
			defer client.CloseIdleConnections()
			_, err = endpointCredentialPost(ctx, client, credentialControlURL(config, "confirm"), nil, http.StatusNoContent)
		}
		if err == nil {
			state.ControlConfirmed = true
			if err := s.save(state); err != nil {
				return err
			}
		}
		errorsSeen = errors.Join(errorsSeen, err)
	}
	if !state.IngestConfirmed {
		client, err := config.IngestHTTPClient()
		if err == nil {
			defer client.CloseIdleConnections()
			_, err = endpointCredentialPost(ctx, client, strings.TrimRight(config.IngestURL, "/")+"/api/ingest/v1/endpoint-credentials:confirm", nil, http.StatusNoContent)
		}
		if err == nil {
			state.IngestConfirmed = true
			if err := s.save(state); err != nil {
				return err
			}
		}
		errorsSeen = errors.Join(errorsSeen, err)
	}
	if !state.ControlConfirmed || !state.IngestConfirmed {
		return errorsSeen
	}
	bundle := *state.Attempt.Bundle
	bundle.OverlapExpiresAt = nil
	state.Attempt.Bundle = &bundle
	if err := s.save(state); err != nil {
		return err
	}
	if s.live != nil {
		s.live.confirmed(bundle.ExpiresAt)
	} else {
		s.notifyChanged()
	}
	return nil
}
