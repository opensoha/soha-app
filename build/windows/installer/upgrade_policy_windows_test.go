//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLegacyRegistrationMatchesOldNSISLayout(t *testing.T) {
	const app = `D:\Managed Apps\Soha\soha-app.exe`
	const uninstaller = `D:\Managed Apps\Soha\uninstall.exe`
	values := map[string]string{
		"Publisher": "OpenSoha", "DisplayName": "Soha",
		"DisplayIcon": strings.ToLower(app), "UninstallString": `"` + uninstaller + `"`,
		"QuietUninstallString": `"` + uninstaller + `" /S`,
	}
	read := func(key string) string { return values[key] }
	if !legacyRegistryMatches(app, uninstaller, read) {
		t.Fatal("legacy NSIS layout was not recognized")
	}
	for key, original := range values {
		values[key] = original + " unrelated"
		if legacyRegistryMatches(app, uninstaller, read) {
			t.Errorf("changed %s was accepted", key)
		}
		values[key] = original
	}
}

func TestPinChangeOnlyUpdatesAppTrustFields(t *testing.T) {
	const old = `{"UIExecutable":"old","uiExecutable":"old-duplicate","uiCodeIdentity":"sha256:1111","strictAdmissionUiLease":true,"nativeUiUserId":"employee-id","state":{"device":"same-id"}}`
	const app = `C:\Program Files\OpenSoha\Soha\versions\release-123\soha-app.exe`
	const pin = "sha256:2222"
	raw, err := replaceConfigPin([]byte(old), app, pin)
	if err != nil {
		t.Fatal(err)
	}
	var next map[string]json.RawMessage
	if err := json.Unmarshal(raw, &next); err != nil {
		t.Fatal(err)
	}
	var path string
	if err := json.Unmarshal(next["uiExecutable"], &path); err != nil || path != app {
		t.Fatalf("new path = %q, %v", path, err)
	}
	if string(next["uiCodeIdentity"]) != `"`+pin+`"` || string(next["strictAdmissionUiLease"]) != "true" ||
		string(next["nativeUiUserId"]) != `"employee-id"` || string(next["state"]) != `{"device":"same-id"}` || len(next) != 5 {
		t.Fatalf("trusted pin migration changed other configuration: %s", string(raw))
	}
}

func TestPinChangePreservesOrderOfExistingAuthorizationFields(t *testing.T) {
	raw := []byte(`{"strictAdmissionUiLease":false,"STRICTADMISSIONUILEASE":true,"uiExecutable":"old","uiCodeIdentity":"old-pin"}`)
	next, err := replaceConfigPin(raw, "next", "next-pin")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Strict bool `json:"strictAdmissionUiLease"`
	}
	if err := json.Unmarshal(next, &config); err != nil || !config.Strict {
		t.Fatalf("migration changed the effective strict admission setting: %v, %s", err, next)
	}
}

func TestConfigChangeJournalReplaysInBothDirections(t *testing.T) {
	original := configDigest([]byte("previous JSON"))
	candidate := configDigest([]byte("new JSON"))
	change := uiConfigChange{Before: original, After: candidate}
	for _, tc := range []struct {
		current, want, backup string
		restore, replace      bool
	}{
		{original, candidate, afterUIConfig, false, true},
		{candidate, candidate, afterUIConfig, false, false},
		{candidate, original, beforeUIConfig, true, true},
		{original, original, beforeUIConfig, true, false},
	} {
		want, backup, replace, err := configChangeTarget(change, tc.current, tc.restore)
		if err != nil || want != tc.want || backup != tc.backup || replace != tc.replace {
			t.Fatalf("unexpected journal replay for %+v: %q, %q, %v, %v", tc, want, backup, replace, err)
		}
	}
	for _, restore := range []bool{false, true} {
		if _, _, _, err := configChangeTarget(change, configDigest([]byte("administrator edit")), restore); err == nil {
			t.Fatal("unrelated config modification would be overwritten")
		}
	}
}
