//go:build darwin || linux

package endpointservice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/opensoha/soha-app/internal/hostedalias"
)

type offlineEAPRevoker struct {
	*fakeEAPControl
	calls int
}

func (control *offlineEAPRevoker) RevokeEAPCertificate(context.Context, EAPCertificateRevokeRequest) (EAPCertificateRevokeResult, error) {
	control.calls++
	return EAPCertificateRevokeResult{}, errors.New("control server offline")
}

type offlineEAPSystem struct {
	*fakeEAPSystem
	profileID string
}

func (system *offlineEAPSystem) Cleanup(ctx context.Context, job EAPCleanup) error {
	if job.RequestID == "earlier-identity" && system.installed[system.profileID] != "" {
		return errors.New("an owned profile still uses an earlier identity")
	}
	return system.fakeEAPSystem.Cleanup(ctx, job)
}

func TestUnixAdmissionCleanupRecoversWithoutEnrollment(t *testing.T) {
	manager, control, system, profile := admissionFixture(t)
	ctx := t.Context()
	if err := manager.Prepare(ctx, AdmissionInput{ProfileID: profile.ID, AdapterID: "wifi-1"}); err != nil {
		t.Fatal(err)
	}
	system.installed[profile.ID] = "foreign-replacement"
	system.installed["unrelated"] = "unrelated"
	manager.queueCleanup(EAPCleanup{RequestID: "earlier-identity"})
	if err := manager.save(); err != nil {
		t.Fatal(err)
	}

	// Recover from the local EAP journal alone, with no enrollment file, grant or policy.
	raw, err := os.ReadFile(manager.path)
	if err != nil {
		t.Fatal(err)
	}
	offline := &offlineEAPRevoker{fakeEAPControl: control}
	recovered := &AdmissionManager{
		path: manager.path, system: &offlineEAPSystem{fakeEAPSystem: system, profileID: profile.ID}, control: offline,
	}
	if err := recovered.loadState(raw, ""); err != nil {
		t.Fatal(err)
	}
	if err := recovered.cleanLocalAdmission(ctx); err == nil || len(recovered.state.Selections) != 1 {
		t.Fatal("cleanup accepted a replaced profile or discarded its recovery record")
	}

	system.installed[profile.ID] = control.certificate.Fingerprint
	system.cleanupError = errors.New("interrupted platform key cleanup")
	if err := recovered.cleanLocalAdmission(ctx); err == nil || len(recovered.state.Cleanup) == 0 {
		t.Fatal("cleanup forgot unfinished key cleanup")
	}
	if system.installed[profile.ID] != "" {
		t.Fatal("older key cleanup prevented the owned profile from being removed")
	}
	raw, err = os.ReadFile(manager.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := recovered.loadState(raw, ""); err != nil {
		t.Fatal(err)
	}
	system.cleanupError = nil
	if err := recovered.cleanLocalAdmission(ctx); err != nil {
		t.Fatal(err)
	}
	if offline.calls != 0 || len(recovered.state.Cleanup) != 0 || len(recovered.state.Selections) != 0 || len(system.installed) != 1 || system.installed["unrelated"] != "unrelated" {
		t.Fatal("offline cleanup used remote revocation, left recovery work, or changed an unrelated profile")
	}
}

func TestUnixCleanupRecognizesCredentialScratch(t *testing.T) {
	for _, fixture := range []struct {
		value any
		owned bool
	}{
		{endpointOnboardingState{}, true},
		{hostedalias.State{}, false},
		{uint32(501), false},
	} {
		raw, err := json.Marshal(fixture.value)
		if err != nil {
			t.Fatal(err)
		}
		if got := legacyUnixCredentialScratch(raw); got != fixture.owned {
			t.Errorf("legacy temporary file ownership for %T = %v", fixture.value, got)
		}
	}
	if !legacyUnixCredentialScratch([]byte(`{"binding":{"serverOrigin":"https://example.test"},`)) {
		t.Fatal("interrupted legacy credential write was not recognized")
	}
	for name, owned := range map[string]bool{
		".credentials.json.tmp-123":  true,
		".hosted-alias.json.tmp-123": false,
		"credentials.json":           false,
	} {
		if unixCredentialTemporaryFile.MatchString(name) != owned {
			t.Errorf("temporary credential file ownership for %q differs", name)
		}
	}
}

func TestLocalDisableIPCRequiresTrustedPeerAndAnEmptyRequest(t *testing.T) {
	uid := uint32(501)
	service := &OnboardingService{verifyPeer: func(net.Conn) (onboardingPeer, error) {
		return onboardingPeer{uid: uid, executable: "/Applications/soha-app.app/Contents/MacOS/soha-app"}, nil
	}}
	cleanup := NewUnixEndpointDisable(service, 502)
	attempts := 0
	cleanup.run = func(context.Context, *Manager) error {
		attempts++
		if attempts == 1 {
			return errors.New("native cleanup failed")
		}
		return nil
	}
	exchange := func(request IPCRequest) error {
		t.Helper()
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveEndpointIPCConnection(ctx, server, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, cleanup)
		}()
		_, err := exchangeIPCStatus(ctx, client, request)
		<-done
		return err
	}
	request := IPCRequest{Action: ipcLocalDisable}
	if err := exchange(request); err == nil || attempts != 0 {
		t.Fatal("cleanup allowed the wrong desktop UID")
	}
	uid = 502
	if err := exchange(IPCRequest{Action: ipcLocalDisable, Admission: &AdmissionInput{ProfileID: "supplied"}}); err == nil || attempts != 0 {
		t.Fatal("cleanup accepted client-supplied ownership data")
	}
	if err := exchange(request); err == nil || cleanup.disabled || attempts != 1 {
		t.Fatal("cleanup failure was reported as successful disable")
	}
	if err := exchange(request); err != nil || !cleanup.disabled || attempts != 2 {
		t.Fatalf("successful retry did not authorize service disable: %v", err)
	}
	if err := exchange(request); err != nil || attempts != 2 {
		t.Fatalf("confirmed cleanup was not idempotent: %v", err)
	}
	if err := exchange(IPCRequest{Action: "status"}); err != nil {
		t.Fatalf("status failed while awaiting unregister: %v", err)
	}
}
