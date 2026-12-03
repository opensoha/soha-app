package networkdoctor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

func testInterfaces(t *testing.T, names ...string) []net.Interface {
	t.Helper()
	result := make([]net.Interface, 0, len(names))
	for _, name := range names {
		flags := net.FlagUp
		mtu := 1500
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "wintun") {
			mtu = 1420
		}
		result = append(result, net.Interface{Name: name, MTU: mtu, Flags: flags, HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}})
	}
	return result
}

func testOptions(t *testing.T) Options {
	t.Helper()
	interfaces := testInterfaces(t, "en0", "utun4")
	addrs := map[string][]net.Addr{
		"en0":   {&net.IPNet{IP: net.ParseIP("192.168.1.20"), Mask: net.CIDRMask(24, 32)}},
		"utun4": {&net.IPNet{IP: net.ParseIP("10.8.0.2"), Mask: net.CIDRMask(32, 32)}},
	}
	fixedNow := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	return Options{
		Platform:   "darwin",
		Arch:       "arm64",
		AppVersion: "0.2.0",
		ServerURL:  "https://soha.example.com",
		Now:        func() time.Time { return fixedNow },
		Interfaces: func() ([]net.Interface, error) { return interfaces, nil },
		InterfaceAddrs: func(iface net.Interface) ([]net.Addr, error) {
			return addrs[iface.Name], nil
		},
		LookupHost: func(context.Context, string) ([]string, error) {
			return []string{"203.0.113.10"}, nil
		},
		RuntimeStatus: func(context.Context) (endpointservice.Status, error) {
			return endpointservice.Status{State: "connected", Phase: "steady", SessionID: "session-1", GatewayID: "gateway-1"}, nil
		},
		AdmissionStatus: func(context.Context) (endpointservice.AdmissionStatus, error) {
			return endpointservice.AdmissionStatus{Supported: true, CertificateUntil: time.Now().Add(90 * 24 * time.Hour)}, nil
		},
		InterceptionStatus: func(context.Context) (endpointservice.InterceptionStatus, error) {
			return endpointservice.InterceptionStatus{State: "inactive", Generation: 3}, nil
		},
		MihomoStatus: func(context.Context) (endpointservice.MihomoAppStatus, error) {
			return endpointservice.MihomoAppStatus{Configured: true, ProfileID: "profile-1", Proxies: []string{"direct"}}, nil
		},
		TLSProbe: func(context.Context, string) (TLSProbeResult, error) {
			return TLSProbeResult{
				Checked:       true,
				Version:       "TLS 1.3",
				ExpiresAt:     time.Now().Add(60 * 24 * time.Hour),
				DaysRemaining: 60,
				Duration:      12 * time.Millisecond,
			}, nil
		},
		GatewayProbe: func(context.Context, string) (GatewayProbeResult, error) {
			return GatewayProbeResult{URL: "https://soha.example.com/api/v1/healthz", StatusCode: 200, HealthStatus: "ok", LatencyMs: 18}, nil
		},
		VerifyComponents: func(context.Context, string, string, string) (ComponentVerification, error) {
			return ComponentVerification{Valid: true, WintunPresent: true, MihomoPresent: true, ManifestAvailable: true, HashVerified: true}, nil
		},
		RunCommand: func(context.Context, string, ...string) (string, error) { return "", nil },
	}
}

func findCheck(t *testing.T, report DoctorReport, id string) CheckItem {
	t.Helper()
	for _, check := range report.Checks {
		if check.ID == id {
			return check
		}
	}
	t.Fatalf("check %q not found in report", id)
	return CheckItem{}
}

func TestCheckReportContainsAllChecks(t *testing.T) {
	report := NewDoctor(testOptions(t)).Check(context.Background())
	if len(report.Checks) != maxReportCheckCount {
		t.Fatalf("expected %d checks, got %d", maxReportCheckCount, len(report.Checks))
	}
	for _, id := range []string{"nic", "dns", "wintun_runtime", "certificates", "gateway", "coexistence"} {
		findCheck(t, report, id)
	}
	if report.OverallStatus != CheckOK {
		t.Fatalf("expected ok overall status, got %q: %+v", report.OverallStatus, report.Checks)
	}
	if report.Platform != "darwin" || report.Arch != "arm64" || report.AppVersion != "0.2.0" {
		t.Fatalf("unexpected report metadata: %+v", report)
	}
	if report.CheckedAt != "2026-11-30T08:00:00Z" {
		t.Fatalf("unexpected checkedAt %q", report.CheckedAt)
	}
}

func TestCheckNICReportsLowMTUAndTunnel(t *testing.T) {
	options := testOptions(t)
	interfaces := testInterfaces(t, "en0", "utun4")
	interfaces[0].MTU = 1200
	options.Interfaces = func() ([]net.Interface, error) { return interfaces, nil }
	report := NewDoctor(options).Check(context.Background())
	nic := findCheck(t, report, "nic")
	if nic.Status != CheckWarning || nic.Code != "nic_mtu_low" {
		t.Fatalf("expected MTU warning, got %+v", nic)
	}
	details, _ := nic.Details["tunnelInterfaces"].([]interfaceDetail)
	if len(details) != 1 || details[0].Tunnel != "utun" {
		t.Fatalf("expected utun tunnel interface, got %+v", nic.Details["tunnelInterfaces"])
	}
}

func TestCheckNICFailsWithoutActiveInterface(t *testing.T) {
	options := testOptions(t)
	options.Interfaces = func() ([]net.Interface, error) { return testInterfaces(t, "en0"), nil }
	options.InterfaceAddrs = func(net.Interface) ([]net.Addr, error) { return nil, nil }
	report := NewDoctor(options).Check(context.Background())
	nic := findCheck(t, report, "nic")
	if nic.Status != CheckError || nic.Code != "nic_no_active_interface" {
		t.Fatalf("expected no-active-interface error, got %+v", nic)
	}
}

func TestCheckDNSDetectsMihomoFakeIP(t *testing.T) {
	options := testOptions(t)
	options.LookupHost = func(context.Context, string) ([]string, error) {
		return []string{"198.18.4.10"}, nil
	}
	report := NewDoctor(options).Check(context.Background())
	dns := findCheck(t, report, "dns")
	if dns.Status != CheckWarning || dns.Code != "dns_fake_ip_detected" {
		t.Fatalf("expected fake-ip warning, got %+v", dns)
	}
	if dns.LatencyMs == nil {
		t.Fatal("expected DNS latency to be measured")
	}
}

func TestCheckDNSHandlesResolutionFailure(t *testing.T) {
	options := testOptions(t)
	options.LookupHost = func(context.Context, string) ([]string, error) {
		return nil, errors.New("no such host")
	}
	report := NewDoctor(options).Check(context.Background())
	dns := findCheck(t, report, "dns")
	if dns.Status != CheckError || dns.Code != "dns_resolution_failed" {
		t.Fatalf("expected DNS error, got %+v", dns)
	}
}

func TestCheckWintunNonWindowsDoesNotReportWindowsComponents(t *testing.T) {
	options := testOptions(t)
	report := NewDoctor(options).Check(context.Background())
	runtimeCheck := findCheck(t, report, "wintun_runtime")
	if runtimeCheck.Status != CheckOK {
		t.Fatalf("expected healthy macOS runtime, got %+v", runtimeCheck)
	}
	if _, ok := runtimeCheck.Details["components"]; ok {
		t.Fatal("macOS check must not inspect Windows components")
	}
}

func TestCheckWintunMissingTunnelOnNonWindows(t *testing.T) {
	options := testOptions(t)
	options.Interfaces = func() ([]net.Interface, error) { return testInterfaces(t, "en0"), nil }
	report := NewDoctor(options).Check(context.Background())
	runtimeCheck := findCheck(t, report, "wintun_runtime")
	if runtimeCheck.Status != CheckWarning || runtimeCheck.Code != "wintun_tunnel_missing" {
		t.Fatalf("expected missing tunnel warning, got %+v", runtimeCheck)
	}
}

func TestCheckWintunWindowsVerifiesPinnedHashes(t *testing.T) {
	directory := t.TempDir()
	wintun := []byte("wintun-binary")
	mihomo := []byte("mihomo-binary")
	if err := os.WriteFile(filepath.Join(directory, "wintun.dll"), wintun, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(directory, "mihomo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "mihomo", "mihomo.exe"), mihomo, 0o600); err != nil {
		t.Fatal(err)
	}
	lock := map[string]any{
		"wintun": map[string]any{"version": "0.14", "amd64": sha256Hex(wintun)},
		"mihomo": map[string]any{"amd64": map[string]any{"binarySHA256": sha256Hex(mihomo), "version": "1.19"}},
	}
	raw, _ := json.Marshal(lock)
	if err := os.WriteFile(filepath.Join(directory, "network-components.lock.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	options := testOptions(t)
	options.Platform = "windows"
	options.Arch = "amd64"
	options.ExecutableDir = directory
	options.VerifyComponents = nil
	options.Interfaces = func() ([]net.Interface, error) { return testInterfaces(t, "Ethernet", "wintun0"), nil }
	options.InterfaceAddrs = func(iface net.Interface) ([]net.Addr, error) {
		if iface.Name == "Ethernet" {
			return []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.20"), Mask: net.CIDRMask(24, 32)}}, nil
		}
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.8.0.2"), Mask: net.CIDRMask(32, 32)}}, nil
	}
	report := NewDoctor(options).Check(context.Background())
	runtimeCheck := findCheck(t, report, "wintun_runtime")
	if runtimeCheck.Status != CheckOK {
		t.Fatalf("expected verified Windows runtime, got %+v", runtimeCheck)
	}
	components, ok := runtimeCheck.Details["components"].(ComponentVerification)
	if !ok || !components.HashVerified {
		t.Fatalf("expected hash verification details, got %#v", runtimeCheck.Details["components"])
	}
}

func TestVerifyWindowsComponentsDetectsHashMismatch(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "wintun.dll"), []byte("wintun"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "mihomo.exe"), []byte("mihomo"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock := `{"wintun":{"amd64":"deadbeef"},"mihomo":{"amd64":{"binarySHA256":"deadbeef"}}}`
	if err := os.WriteFile(filepath.Join(directory, "network-components.lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := VerifyWindowsComponents(context.Background(), directory, "windows", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if result.HashVerified || result.Valid {
		t.Fatalf("expected mismatch to be invalid, got %+v", result)
	}
	if len(result.Issues) == 0 {
		t.Fatal("expected mismatch issue")
	}
	if result, _ := VerifyWindowsComponents(context.Background(), directory, "darwin", "arm64"); !result.Valid {
		t.Fatalf("non-windows platform should be valid no-op, got %+v", result)
	}
}

func TestCheckCertificatesExpiredTLS(t *testing.T) {
	options := testOptions(t)
	options.TLSProbe = func(context.Context, string) (TLSProbeResult, error) {
		return TLSProbeResult{Checked: true, Version: "TLS 1.2", ExpiresAt: time.Now().Add(-time.Hour), DaysRemaining: -1}, nil
	}
	report := NewDoctor(options).Check(context.Background())
	certificates := findCheck(t, report, "certificates")
	if certificates.Status != CheckError || certificates.Code != "certificates_expired" {
		t.Fatalf("expected expired certificate error, got %+v", certificates)
	}
}

func TestCheckCertificatesRevokedEnrollment(t *testing.T) {
	options := testOptions(t)
	options.EnrollmentStatus = func(context.Context) (EnrollmentSnapshot, error) {
		return EnrollmentSnapshot{State: "revoked"}, nil
	}
	report := NewDoctor(options).Check(context.Background())
	certificates := findCheck(t, report, "certificates")
	if certificates.Status != CheckError || certificates.Code != "certificates_enrollment_revoked" {
		t.Fatalf("expected revoked enrollment error, got %+v", certificates)
	}
}

func TestCheckGatewayProbeFailure(t *testing.T) {
	options := testOptions(t)
	options.GatewayProbe = func(context.Context, string) (GatewayProbeResult, error) {
		return GatewayProbeResult{}, errors.New("connection refused")
	}
	report := NewDoctor(options).Check(context.Background())
	gateway := findCheck(t, report, "gateway")
	if gateway.Status != CheckError || gateway.Code != "gateway_probe_failed" {
		t.Fatalf("expected gateway probe error, got %+v", gateway)
	}
}

func TestCheckCoexistenceCleanupPending(t *testing.T) {
	options := testOptions(t)
	options.InterceptionStatus = func(context.Context) (endpointservice.InterceptionStatus, error) {
		return endpointservice.InterceptionStatus{State: "cleanup_pending", CleanupPending: true, Generation: 7}, nil
	}
	report := NewDoctor(options).Check(context.Background())
	coexistence := findCheck(t, report, "coexistence")
	if coexistence.Status != CheckError || coexistence.Code != "coexistence_cleanup_pending" {
		t.Fatalf("expected cleanup pending error, got %+v", coexistence)
	}
}

func TestHealRunsBoundedRepairSequence(t *testing.T) {
	options := testOptions(t)
	resetCalls := 0
	refreshCalls := 0
	options.InterceptionStatus = func(context.Context) (endpointservice.InterceptionStatus, error) {
		return endpointservice.InterceptionStatus{State: "cleanup_pending", CleanupPending: true, Generation: 9}, nil
	}
	options.ResetInterception = func(_ context.Context, generation uint64) (endpointservice.InterceptionStatus, error) {
		resetCalls++
		if generation != 9 {
			t.Fatalf("expected generation 9, got %d", generation)
		}
		return endpointservice.InterceptionStatus{State: "inactive", Generation: 10}, nil
	}
	options.RuntimeStatus = func(context.Context) (endpointservice.Status, error) {
		return endpointservice.Status{State: "degraded"}, nil
	}
	options.RefreshRuntime = func(context.Context) (string, error) {
		refreshCalls++
		return "connected", nil
	}
	options.RunCommand = func(context.Context, string, ...string) (string, error) {
		return "", os.ErrPermission
	}
	report := NewDoctor(options).Heal(context.Background())
	if len(report.Steps) != 4 {
		t.Fatalf("expected 4 heal steps, got %d", len(report.Steps))
	}
	if report.Steps[0].Step != "reset_local_interception" || report.Steps[0].Status != "completed" || resetCalls != 1 {
		t.Fatalf("unexpected reset step %+v (calls=%d)", report.Steps[0], resetCalls)
	}
	if report.Steps[1].Step != "flush_dns_cache" || report.Steps[1].Status != "skipped" {
		t.Fatalf("expected permission-denied DNS flush to be skipped, got %+v", report.Steps[1])
	}
	if report.Steps[2].Step != "recover_vpn_proxy_session" || report.Steps[2].Status != "completed" || refreshCalls != 1 {
		t.Fatalf("unexpected runtime step %+v (calls=%d)", report.Steps[2], refreshCalls)
	}
	if report.Steps[3].Step != "reverify_connectivity" || report.Steps[3].Status != "completed" {
		t.Fatalf("unexpected reverify step %+v", report.Steps[3])
	}
	if len(report.PostCheck.Checks) != maxReportCheckCount {
		t.Fatalf("expected post-check with %d checks, got %d", maxReportCheckCount, len(report.PostCheck.Checks))
	}
}

func TestHealSkipsHealthyResources(t *testing.T) {
	options := testOptions(t)
	resetCalls := 0
	refreshCalls := 0
	options.ResetInterception = func(context.Context, uint64) (endpointservice.InterceptionStatus, error) {
		resetCalls++
		return endpointservice.InterceptionStatus{}, nil
	}
	options.RefreshRuntime = func(context.Context) (string, error) {
		refreshCalls++
		return "", nil
	}
	report := NewDoctor(options).Heal(context.Background())
	if resetCalls != 0 || refreshCalls != 0 {
		t.Fatalf("healthy heal must not touch reset/refresh, got reset=%d refresh=%d", resetCalls, refreshCalls)
	}
	if report.Steps[0].Status != "skipped" || report.Steps[2].Status != "skipped" {
		t.Fatalf("expected skipped reset/runtime steps, got %+v", report.Steps)
	}
	if report.Steps[1].Status != "completed" {
		t.Fatalf("expected DNS flush to complete, got %+v", report.Steps[1])
	}
}

func TestHealRefreshesWhenMihomoStatusFails(t *testing.T) {
	options := testOptions(t)
	refreshCalls := 0
	options.MihomoStatus = func(context.Context) (endpointservice.MihomoAppStatus, error) {
		return endpointservice.MihomoAppStatus{}, errors.New("transient mihomo status failure")
	}
	options.RefreshRuntime = func(context.Context) (string, error) {
		refreshCalls++
		return "connected", nil
	}
	report := NewDoctor(options).Heal(context.Background())
	if report.Steps[2].Step != "recover_vpn_proxy_session" || report.Steps[2].Status != "completed" || refreshCalls != 1 {
		t.Fatalf("expected mihomo status failure to trigger runtime refresh, got %+v (calls=%d)", report.Steps[2], refreshCalls)
	}
}

func TestHealResetFailureMarksOverallError(t *testing.T) {
	options := testOptions(t)
	options.InterceptionStatus = func(context.Context) (endpointservice.InterceptionStatus, error) {
		return endpointservice.InterceptionStatus{State: "failed", Generation: 4}, nil
	}
	options.ResetInterception = func(context.Context, uint64) (endpointservice.InterceptionStatus, error) {
		return endpointservice.InterceptionStatus{}, errors.New("reset failed")
	}
	report := NewDoctor(options).Heal(context.Background())
	if report.Steps[0].Status != "failed" {
		t.Fatalf("expected failed reset step, got %+v", report.Steps[0])
	}
	if report.OverallStatus != CheckError {
		t.Fatalf("expected overall error, got %q", report.OverallStatus)
	}
}

func TestRedactStringRemovesCredentialsAndMasksEmail(t *testing.T) {
	input := strings.Join([]string{
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
		"Cookie: session=secret",
		"token " + testJWTFixture(),
		"enrollmentToken=enrollment-secret-value",
		"authorizationToken: authorization-secret-value",
		"handoffChallenge=handoff-secret-value",
		"url https://user:password@example.com/path?accessGrantToken=secret123&state=abc",
		"onboarding https://soha.example.com/handoff?enrollmentToken=url-enrollment-secret&authorization_token=url-authorization-secret&handoffChallenge=url-handoff-secret&challenge=url-challenge-secret",
		"mail alice@corp.example.com",
		"-----BEGIN PRIVATE KEY-----",
		"super-secret-key-material",
		"-----END PRIVATE KEY-----",
	}, "\n")
	output := RedactString(input)
	for _, leaked := range []string{
		"abcdefghijklmnopqrstuvwxyz",
		"session=secret",
		"signaturevalue",
		"enrollment-secret-value",
		"authorization-secret-value",
		"handoff-secret-value",
		"secret123",
		"url-enrollment-secret",
		"url-authorization-secret",
		"url-handoff-secret",
		"url-challenge-secret",
		"user:password",
		"alice@corp.example.com",
		"super-secret-key-material",
	} {
		if strings.Contains(output, leaked) {
			t.Fatalf("secret %q leaked in %q", leaked, output)
		}
	}
	if !strings.Contains(output, "a***@corp.example.com") {
		t.Fatalf("expected masked email, got %q", output)
	}
}

func testJWTFixture() string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1234567890"}`))
	return header + "." + payload + ".signaturevalue"
}

func TestRedactStringRemovesQuotedJSONLogSecrets(t *testing.T) {
	input := `{"authorization":"Bearer abcdefghijkl","cookie":"session=secret","accessGrantToken":"grant-secret","enrollmentToken":"enrollment-secret","authorizationToken":"authorization-secret","handoffChallenge":"handoff-secret","challenge":"challenge-secret","private_key":"private-secret"}`
	output := RedactString(input)
	for _, leaked := range []string{"abcdefghijkl", "session=secret", "grant-secret", "enrollment-secret", "authorization-secret", "handoff-secret", "challenge-secret", "private-secret"} {
		if strings.Contains(output, leaked) {
			t.Fatalf("secret %q leaked in %q", leaked, output)
		}
	}
}

func TestFirstLineTruncatesUTF8Safely(t *testing.T) {
	input := strings.Repeat("网络自检", 100)
	output := firstLine(input)
	if !strings.HasSuffix(output, "...") {
		t.Fatalf("expected truncated output, got %q", output)
	}
	if !utf8.ValidString(output) {
		t.Fatalf("truncation produced invalid UTF-8: %q", output)
	}
}

func TestRedactValueHandlesNestedSensitiveKeys(t *testing.T) {
	value := RedactValue(map[string]any{
		"accessGrantToken":   "grant-token",
		"enrollmentToken":    "enrollment-token",
		"authorizationToken": "authorization-token",
		"handoffChallenge":   "handoff-challenge",
		"challenge":          "challenge-token",
		"nested": map[string]any{
			"password": "hunter2",
			"note":     "contact bob@corp.example.com",
			"list":     []any{"Authorization: Bearer abcdefghijk"},
			"pem":      "-----BEGIN CERTIFICATE-----\nMIIBcertificateMaterial\n-----END CERTIFICATE-----",
		},
	})
	encoded, _ := json.Marshal(value)
	text := string(encoded)
	for _, leaked := range []string{"grant-token", "enrollment-token", "authorization-token", "handoff-challenge", "challenge-token", "hunter2", "bob@corp.example.com", "abcdefghijk", "MIIBcertificateMaterial"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("secret %q leaked in %s", leaked, text)
		}
	}
}

func TestExportWritesRedactedStructuredLogSummary(t *testing.T) {
	options := testOptions(t)
	logDirectory := t.TempDir()
	downloadDirectory := t.TempDir()
	options.LogDirectory = logDirectory
	options.DownloadDir = downloadDirectory
	lines := make([]string, 0, 150)
	for index := 0; index < 149; index++ {
		lines = append(lines, structuredLogLine(t, map[string]any{
			"timestamp": time.Date(2026, 11, 30, 8, 0, index, 0, time.UTC).Format(time.RFC3339Nano),
			"level":     "info",
			"component": "runtime",
			"event":     "app.started",
			"message":   "history line " + string(rune('a'+index%26)),
		}))
	}
	lines = append(lines, structuredLogLine(t, map[string]any{
		"timestamp":          "2026-11-30T08:02:29Z",
		"level":              "WARN",
		"component":          "network",
		"event":              "app.network.request.failed",
		"message":            "Authorization: Bearer supersecrettoken123 alice@corp.example.com",
		"error":              "-----BEGIN PRIVATE KEY-----\nprivate-material\n-----END PRIVATE KEY-----",
		"enrollmentToken":    "enrollment-log-secret",
		"authorizationToken": "authorization-log-secret",
		"handoffChallenge":   "handoff-log-secret",
		"payload":            map[string]any{"challenge": "challenge-log-secret"},
	}))
	if err := os.WriteFile(filepath.Join(logDirectory, appDiagnosticLogName), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doctor := NewDoctor(options)
	result, err := doctor.Export(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if result.FilePath != "" || result.FileName != "" {
		t.Fatalf("saveToDisk=false must not write a file, got %+v", result)
	}
	logs, ok := result.Bundle["logs"].(map[string]any)
	if !ok {
		t.Fatalf("expected logs summary, got %#v", result.Bundle["logs"])
	}
	if logs["fileName"] != appDiagnosticLogName {
		t.Fatalf("unexpected log source: %#v", logs["fileName"])
	}
	if count, _ := logs["recordCount"].(float64); count != maxLogTailLines {
		t.Fatalf("expected %d bounded records, got %#v", maxLogTailLines, logs["recordCount"])
	}
	encodedLogs, err := json.Marshal(logs)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(encodedLogs)
	for _, leaked := range []string{"supersecrettoken123", "alice@corp.example.com", "private-material", "enrollment-log-secret", "authorization-log-secret", "handoff-log-secret", "challenge-log-secret", `"message"`, `"payload"`, `"tail"`} {
		if strings.Contains(logText, leaked) {
			t.Fatalf("diagnostic logs contain forbidden value %q: %s", leaked, logText)
		}
	}
	for _, expected := range []string{`"level":"warn"`, `"event":"app.network.request.failed"`, `"component":"network"`} {
		if !strings.Contains(logText, expected) {
			t.Fatalf("diagnostic logs lost %s: %s", expected, logText)
		}
	}

	result, err = doctor.Export(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if result.FilePath == "" || result.FileName == "" {
		t.Fatalf("expected exported file, got %+v", result)
	}
	info, err := os.Stat(result.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 diagnostics file, got %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(result.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "supersecrettoken123") || strings.Contains(string(raw), "alice@corp.example.com") || strings.Contains(string(raw), "private-material") {
		t.Fatal("exported diagnostics file contains unredacted secrets")
	}
}

func TestDiagnosticLogSummaryIgnoresUnrelatedFilesAndIncompleteRecords(t *testing.T) {
	directory := t.TempDir()
	currentPath := filepath.Join(directory, appDiagnosticLogName)
	current := strings.Join([]string{
		`{"timestamp":"2026-11-30T08:00:00Z","level":"info","component":"network","event":"app.started","message":"Authorization: Bearer truncated-secret`,
		"Authorization: Bearer plain-line-secret",
		structuredLogLine(t, map[string]any{
			"timestamp": "2026-11-30T08:00:01Z",
			"level":     "info",
			"component": "runtime",
			"event":     "app.started",
			"message":   "safe message",
		}),
		structuredLogLine(t, map[string]any{
			"timestamp": "2026-11-30T08:00:02Z",
			"level":     "warn",
			"component": "network",
			"event":     "app.network.request.failed",
			"message":   "-----BEGIN PRIVATE KEY----- complete-pem-secret -----END PRIVATE KEY-----",
		}),
		`{"timestamp":"2026-11-30T08:00:03Z","level":"error","component":"network","event":"app.started","handoffChallenge":"incomplete-tail-secret"`,
	}, "\n")
	if err := os.WriteFile(currentPath, []byte(current), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, appDiagnosticLogBackup), []byte(structuredLogLine(t, map[string]any{
		"timestamp": "2026-11-30T07:59:00Z",
		"level":     "error",
		"component": "session",
		"event":     "app.session.credential_read_failed",
		"error":     "Authorization: Bearer backup-secret",
	})+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"latest.log": structuredLogLine(t, map[string]any{
			"timestamp": "2026-11-30T08:03:00Z",
			"level":     "info",
			"component": "runtime",
			"event":     "app.unrelated",
			"message":   "unrelated-latest-secret",
		}) + "\n",
		appDiagnosticLogName + ".2": structuredLogLine(t, map[string]any{
			"timestamp": "2026-11-30T08:04:00Z",
			"level":     "info",
			"component": "runtime",
			"event":     "app.unrelated.rotation",
			"message":   "unrelated-rotation-secret",
		}) + "\n",
	} {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(time.Hour)
		if err := os.Chtimes(path, future, future); err != nil {
			t.Fatal(err)
		}
	}

	logs := diagnosticLogSummary(directory)
	if logs["fileName"] != appDiagnosticLogName || logs["recordCount"] != 3 {
		t.Fatalf("unexpected log summary: %#v", logs)
	}
	encoded, err := json.Marshal(logs)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, forbidden := range []string{"truncated-secret", "plain-line-secret", "complete-pem-secret", "incomplete-tail-secret", "backup-secret", "unrelated-latest-secret", "unrelated-rotation-secret", `"message"`, `"payload"`} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("log summary contains forbidden value %q: %s", forbidden, text)
		}
	}
	for _, expected := range []string{`"fileName":"soha.log"`, `"fileName":"soha.log.1"`, `"event":"app.started"`, `"event":"app.session.credential_read_failed"`} {
		if !strings.Contains(text, expected) {
			t.Fatalf("log summary lost %s: %s", expected, text)
		}
	}
}

func TestDiagnosticLogSummarySkipsSymlinkedAppLog(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.log")
	if err := os.WriteFile(target, []byte(structuredLogLine(t, map[string]any{
		"timestamp": "2026-11-30T08:00:00Z",
		"level":     "info",
		"component": "network",
		"event":     "app.started",
		"message":   "symlink-target-secret",
	})+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, appDiagnosticLogName)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, appDiagnosticLogBackup), []byte(structuredLogLine(t, map[string]any{
		"timestamp": "2026-11-30T07:59:00Z",
		"level":     "warn",
		"component": "runtime",
		"event":     "app.started",
	})+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	logs := diagnosticLogSummary(directory)
	encoded, err := json.Marshal(logs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "symlink-target-secret") || logs["fileName"] != appDiagnosticLogBackup {
		t.Fatalf("symlinked app log was selected: %s", encoded)
	}
}

func TestReadAppLogRecordsHonorsCountBound(t *testing.T) {
	directory := t.TempDir()
	lines := make([]string, 0, 5)
	for index := 0; index < 5; index++ {
		lines = append(lines, structuredLogLine(t, map[string]any{
			"timestamp": time.Date(2026, 11, 30, 8, 0, index, 0, time.UTC).Format(time.RFC3339Nano),
			"level":     "info",
			"component": "runtime",
			"event":     "app.started",
		}))
	}
	path := filepath.Join(directory, appDiagnosticLogName)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	records, found, err := readAppLogRecords(path, 2, maxLogTailBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !found || len(records) != 2 {
		t.Fatalf("expected two bounded records, got found=%v records=%#v", found, records)
	}
}

func structuredLogLine(t *testing.T, fields map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func sha256Hex(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
