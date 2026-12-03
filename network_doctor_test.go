package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opensoha/soha-app/internal/networkdoctor"
)

type fakeNetworkDoctorRunner struct {
	checkCalls  int
	healCalls   int
	exportCalls int
	saveToDisk  bool
	exportErr   error
	report      networkdoctor.DoctorReport
	healReport  networkdoctor.HealReport
	exportValue networkdoctor.ExportResult
}

func (runner *fakeNetworkDoctorRunner) Check(context.Context) networkdoctor.DoctorReport {
	runner.checkCalls++
	return runner.report
}

func (runner *fakeNetworkDoctorRunner) Heal(context.Context) networkdoctor.HealReport {
	runner.healCalls++
	return runner.healReport
}

func (runner *fakeNetworkDoctorRunner) Export(_ context.Context, saveToDisk bool) (networkdoctor.ExportResult, error) {
	runner.exportCalls++
	runner.saveToDisk = saveToDisk
	return runner.exportValue, runner.exportErr
}

func newDoctorTestRuntime(runner networkDoctorRunner) *appRuntime {
	return &appRuntime{
		version: "0.2.0",
		networkDoctorFactory: func() networkDoctorRunner {
			return runner
		},
	}
}

func doctorRequest(t *testing.T, runtimeAPI *appRuntime, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	recorder := httptest.NewRecorder()
	runtimeAPI.ServeHTTP(recorder, request)
	return recorder
}

func TestNetworkDoctorCheckEndpoint(t *testing.T) {
	runner := &fakeNetworkDoctorRunner{
		report: networkdoctor.DoctorReport{
			OverallStatus: networkdoctor.CheckWarning,
			Platform:      "darwin",
			Checks: []networkdoctor.CheckItem{
				{ID: "dns", Title: "DNS resolution", Status: networkdoctor.CheckWarning, Code: "dns_fake_ip_detected", Summary: "fake ip"},
			},
		},
	}
	recorder := doctorRequest(t, newDoctorTestRuntime(runner), http.MethodGet, "/app/v1/network/doctor", "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recorder.Code, recorder.Body.String())
	}
	var report networkdoctor.DoctorReport
	if err := json.Unmarshal(recorder.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.OverallStatus != networkdoctor.CheckWarning || len(report.Checks) != 1 {
		t.Fatalf("unexpected report %+v", report)
	}
	if runner.checkCalls != 1 {
		t.Fatalf("expected one check call, got %d", runner.checkCalls)
	}
}

func TestNetworkDoctorExportEndpointPassesSaveFlag(t *testing.T) {
	runner := &fakeNetworkDoctorRunner{
		exportValue: networkdoctor.ExportResult{
			ExportedAt: "2026-11-30T08:00:00Z",
			FilePath:   "/tmp/soha-network-diagnostics.json",
			FileName:   "soha-network-diagnostics.json",
			Bundle:     map[string]any{"schemaVersion": 1},
		},
	}
	recorder := doctorRequest(t, newDoctorTestRuntime(runner), http.MethodPost, "/app/v1/network/doctor/export", `{"saveToDisk":true}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if !runner.saveToDisk || runner.exportCalls != 1 {
		t.Fatalf("expected saveToDisk=true and one export call, got %+v", runner)
	}
	var result networkdoctor.ExportResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.FilePath != "/tmp/soha-network-diagnostics.json" {
		t.Fatalf("unexpected export result %+v", result)
	}
}

func TestNetworkDoctorExportRejectsInvalidBody(t *testing.T) {
	runner := &fakeNetworkDoctorRunner{}
	recorder := doctorRequest(t, newDoctorTestRuntime(runner), http.MethodPost, "/app/v1/network/doctor/export", `{"saveToDisk":"yes"}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if runner.exportCalls != 0 {
		t.Fatalf("invalid request must not reach exporter")
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Error.Code != "invalid_network_doctor_request" {
		t.Fatalf("unexpected error code %q", payload.Error.Code)
	}
}

func TestNetworkDoctorExportFailureIsRedacted(t *testing.T) {
	runner := &fakeNetworkDoctorRunner{exportErr: errors.New("permission denied: /Users/alice/Downloads")}
	recorder := doctorRequest(t, newDoctorTestRuntime(runner), http.MethodPost, "/app/v1/network/doctor/export", `{"saveToDisk":true}`)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), "alice") {
		t.Fatalf("export error leaked a path: %s", recorder.Body.String())
	}
}

func TestNetworkDoctorHealEndpoint(t *testing.T) {
	runner := &fakeNetworkDoctorRunner{
		healReport: networkdoctor.HealReport{
			OverallStatus: networkdoctor.CheckOK,
			Steps: []networkdoctor.HealStepResult{
				{Step: "flush_dns_cache", Status: "completed", Summary: "flushed"},
			},
		},
	}
	recorder := doctorRequest(t, newDoctorTestRuntime(runner), http.MethodPost, "/app/v1/network/doctor/heal", "{}")
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recorder.Code, recorder.Body.String())
	}
	var report networkdoctor.HealReport
	if err := json.Unmarshal(recorder.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Steps) != 1 || report.Steps[0].Step != "flush_dns_cache" {
		t.Fatalf("unexpected heal report %+v", report)
	}
}

func TestNetworkDoctorHealBusy(t *testing.T) {
	runner := &fakeNetworkDoctorRunner{}
	runtimeAPI := newDoctorTestRuntime(runner)
	runtimeAPI.networkDoctorMu.Lock()
	defer runtimeAPI.networkDoctorMu.Unlock()
	recorder := doctorRequest(t, runtimeAPI, http.MethodPost, "/app/v1/network/doctor/heal", "{}")
	if recorder.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Error.Code != "network_doctor_busy" {
		t.Fatalf("unexpected error code %q", payload.Error.Code)
	}
	if runner.healCalls != 0 {
		t.Fatal("busy heal must not run")
	}
}

func TestNetworkDoctorUnavailable(t *testing.T) {
	runtimeAPI := &appRuntime{}
	recorder := doctorRequest(t, runtimeAPI, http.MethodGet, "/app/v1/network/doctor", "")
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if !bytes.Contains(recorder.Body.Bytes(), []byte("network_doctor_unavailable")) {
		t.Fatalf("unexpected body %s", recorder.Body.String())
	}
}

func TestNetworkDoctorRejectsWrongMethod(t *testing.T) {
	runner := &fakeNetworkDoctorRunner{}
	recorder := doctorRequest(t, newDoctorTestRuntime(runner), http.MethodDelete, "/app/v1/network/doctor", "")
	if recorder.Code != http.StatusMethodNotAllowed && recorder.Code != http.StatusNotFound {
		t.Fatalf("expected method/not-found rejection, got %d", recorder.Code)
	}
	if runner.checkCalls != 0 {
		t.Fatal("wrong method must not run a check")
	}
}
