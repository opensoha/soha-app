//go:build darwin || linux

package endpointservice

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestOnboardingReleasedProofIsBoundToSameMachineAndExactAttempt(t *testing.T) {
	old := OnboardingBinding{ServerOrigin: "https://example.test", UserID: "first", SessionID: "first-login", DeviceID: "desktop"}
	current := old
	current.UserID, current.SessionID = "second", "second-login"
	const requestID = "8d6983c3-de26-4a36-9259-ce0ac56cf972"
	const attemptProof = "device-proof-0123456789abcdefghijk"
	store := &memoryOnboardingStore{state: endpointOnboardingState{
		Binding: old, UnixUID: 501, Executable: "/installed/soha-app",
		RequestID: requestID, RuntimeID: "runtime", Submitted: true,
		Attempt: endpointCredentialAttempt{Proof: OnboardingProof{Challenge: attemptProof}},
	}}
	uid := uint32(501)
	verify := func(net.Conn) (onboardingPeer, error) {
		return onboardingPeer{uid: uid, executable: "/installed/soha-app"}, nil
	}
	service, err := newOnboardingService(store, t.TempDir(), "fixture", "0.2.0", verify)
	if err != nil {
		t.Fatal(err)
	}
	retire := OnboardingInput{Binding: old, RequestID: requestID, RuntimeID: "runtime", RemoteStatus: "removed"}
	retire.Binding.SessionID = "owner-relogged"
	if _, err := service.handle(t.Context(), nil, OnboardingCancel, retire); err != nil {
		t.Fatal(err)
	}
	if store.state.hasOwner() || store.state.ReleasedRequest == nil || store.state.Authorization != "" {
		t.Fatal("release must clear credentials and retain the exact handoff proof")
	}
	input := OnboardingInput{Binding: current}
	uid = 502
	if _, err := service.handle(t.Context(), nil, OnboardingHandoffInspect, input); err == nil {
		t.Fatal("different desktop UID read a prior release proof")
	}
	uid = 501
	if _, err := service.handle(t.Context(), nil, OnboardingBegin, input); err == nil || store.state.ReleasedRequest == nil {
		t.Fatal("a new attempt replaced the protected release proof before handoff")
	}
	wrongServer := input
	wrongServer.Binding.ServerOrigin = "https://another.example.test"
	if _, err := service.handle(t.Context(), nil, OnboardingHandoffInspect, wrongServer); err == nil {
		t.Fatal("another origin read a prior release proof")
	}
	receipt, err := service.handle(t.Context(), nil, OnboardingHandoffInspect, input)
	if err != nil || receipt.RequestID != requestID || receipt.Challenge != attemptProof {
		t.Fatalf("same desktop could not recover its release proof: %v", err)
	}
	input.RequestID, input.RuntimeID, input.HandoffChallenge = requestID, "another-runtime", receipt.Challenge
	if _, err := service.handle(t.Context(), nil, OnboardingHandoffComplete, input); err == nil {
		t.Fatal("a different runtime completed the handoff")
	}
	input.RuntimeID = receipt.RuntimeID
	if _, err := service.handle(t.Context(), nil, OnboardingHandoffComplete, input); err != nil ||
		store.state.hasOwner() || store.state.ReleasedRequest != nil {
		t.Fatalf("handoff did not consume the protected local proof: %v", err)
	}
}

func TestOnboardingReopensRevokedInactiveAttemptAfterVerifiedUnblock(t *testing.T) {
	binding := OnboardingBinding{ServerOrigin: "https://example.test", UserID: "owner", SessionID: "initial-login", DeviceID: "desktop"}
	store := &memoryOnboardingStore{state: endpointOnboardingState{
		Binding: binding, UnixUID: 501, Executable: "/installed/soha-app",
		RequestID: "request", RuntimeID: "runtime", RemoteStatus: "pending", Submitted: true,
	}}
	service, err := newOnboardingService(store, t.TempDir(), "fixture", "0.2.0", func(net.Conn) (onboardingPeer, error) {
		return onboardingPeer{uid: 501, executable: "/installed/soha-app"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	binding.SessionID = "new-login"
	input := OnboardingInput{Binding: binding, RequestID: "request", RuntimeID: "runtime", RemoteStatus: "revoked"}
	if _, err := service.handle(t.Context(), nil, OnboardingReopen, input); err == nil {
		t.Fatal("blocked attempt reopened")
	}
	input.Unblocked = true
	if _, err := service.handle(t.Context(), nil, OnboardingReopen, input); err != nil || store.state.hasOwner() {
		t.Fatalf("verified unblock failed to reopen inactive attempt: %v", err)
	}
}

func TestUnixOnboardingBindsUIDAndPersistsAcrossRestart(t *testing.T) {
	directory := t.TempDir()
	store := unixOnboardingStore{filepath.Join(directory, "credentials.json")}
	uid := uint32(501)
	verify := func(net.Conn) (onboardingPeer, error) {
		return onboardingPeer{uid: uid, executable: "/installed/soha-app"}, nil
	}
	input := OnboardingInput{Binding: OnboardingBinding{
		ServerOrigin: "https://example.test", UserID: "user", SessionID: "session", DeviceID: "device",
	}}
	service, err := newOnboardingService(store, directory, "test", "0.2.0", verify)
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.handle(t.Context(), nil, OnboardingBegin, input)
	if err != nil || first.UnixUID != 501 || first.WindowsSID != "" || first.Challenge == "" {
		t.Fatalf("invalid Unix receipt: %+v, %v", first, err)
	}
	info, err := os.Stat(store.path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("onboarding record is not private")
	}
	service, err = newOnboardingService(store, directory, "test", "0.2.0", verify)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := service.handle(t.Context(), nil, OnboardingInspect, input)
	if err != nil || recovered.UnixUID != 501 || recovered.Challenge != first.Challenge {
		t.Fatal("restart lost the protected Unix identity or challenge")
	}
	uid = 502
	if _, err := service.handle(t.Context(), nil, OnboardingBegin, input); err == nil {
		t.Fatal("another desktop UID replaced the onboarding identity")
	}
}
