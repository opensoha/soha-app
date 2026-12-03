package networkdoctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
	"github.com/opensoha/soha-app/internal/privatefile"
)

const (
	redactedValue          = "[REDACTED]"
	maxLogTailBytes        = 32 << 10
	maxLogRecordBytes      = 8 << 10
	maxLogTailLines        = 100
	appDiagnosticLogName   = "soha.log"
	appDiagnosticLogBackup = appDiagnosticLogName + ".1"
	diagnosticPrefix       = "soha-network-diagnostics-"
)

var (
	pemBlockPattern      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	pemOpenPattern       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*$`)
	authorizationPattern = regexp.MustCompile(`(?i)(["']?\bauthorization\b["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n,;]+)`)
	cookiePattern        = regexp.MustCompile(`(?i)(["']?\b(?:set-cookie|cookie)\b["']?\s*:\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n]+)`)
	bearerPattern        = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}`)
	jwtPattern           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	sensitivePairPattern = regexp.MustCompile(`(?i)(["']?\b(?:enrollment[ _-]?token|authorization[ _-]?token|handoff[ _-]?challenge|challenge|access[_-]?grant[_-]?token|intent[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|controller[ _-]?secret|client[ _-]?secret|api[_-]?key|private[ _-]?key|password|passwd|secret|token)\b["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&#]+)`)
	urlUserInfoPattern   = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/\s@]+@`)
	urlSecretQuery       = regexp.MustCompile(`(?i)([?&#](?:enrollment[ _-]?token|authorization[ _-]?token|handoff[ _-]?challenge|challenge|access[_-]?grant[_-]?token|intent[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|token|client[_-]?secret|controller[_-]?secret|api[_-]?key|password|passwd|secret|code|state)=)[^&#\s]*`)
	emailPattern         = regexp.MustCompile(`(?i)([a-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+)@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})`)
	logIdentifierPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[._-][a-z0-9]+){0,7}$`)
	appLogNames          = []string{appDiagnosticLogName, appDiagnosticLogBackup}
	appLogComponents     = map[string]struct{}{
		"startup":    {},
		"runtime":    {},
		"updater":    {},
		"session":    {},
		"network":    {},
		"renderer":   {},
		"http_proxy": {},
		"software":   {},
	}
)

// RedactValue recursively returns a JSON-safe copy with secrets removed.
func RedactValue(value any) any {
	switch typed := value.(type) {
	case nil, bool, float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, json.Number:
		return typed
	case string:
		return RedactString(typed)
	case []string:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = RedactString(item)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = RedactValue(item)
		}
		return result
	case map[string]string:
		result := make(map[string]any, len(typed))
		for key, item := range typed {
			if sensitiveKey(key) {
				result[key] = redactedValue
			} else {
				result[key] = RedactString(item)
			}
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, item := range typed {
			if sensitiveKey(key) {
				result[key] = redactedValue
			} else {
				result[key] = RedactValue(item)
			}
		}
		return result
	default:
		generic, err := recordMap(value)
		if err != nil {
			return redactedValue
		}
		return RedactValue(generic)
	}
}

// RedactString removes common credentials, tokens and identity details from logs.
func RedactString(value string) string {
	if value == "" {
		return value
	}
	value = pemBlockPattern.ReplaceAllString(value, redactedValue)
	value = pemOpenPattern.ReplaceAllString(value, redactedValue)
	value = authorizationPattern.ReplaceAllString(value, "$1"+redactedValue)
	value = cookiePattern.ReplaceAllString(value, "$1"+redactedValue)
	value = bearerPattern.ReplaceAllString(value, redactedValue)
	value = jwtPattern.ReplaceAllString(value, redactedValue)
	value = sensitivePairPattern.ReplaceAllString(value, "$1"+redactedValue)
	value = urlUserInfoPattern.ReplaceAllString(value, "$1"+redactedValue+"@")
	value = urlSecretQuery.ReplaceAllString(value, "$1"+redactedValue)
	value = emailPattern.ReplaceAllStringFunc(value, maskEmail)
	return value
}

func sensitiveKey(key string) bool {
	normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.TrimSpace(key)))
	switch normalized {
	case "authorization", "proxyauthorization", "cookie", "setcookie", "bearer", "bearertoken",
		"token", "accesstoken", "refreshtoken", "idtoken", "accessgranttoken", "intenttoken",
		"enrollmenttoken", "authorizationtoken", "challenge", "handoffchallenge",
		"password", "passwd", "privatekey", "clientsecret", "controllersecret", "secret", "apikey":
		return true
	}
	for _, suffix := range []string{"password", "passwd", "privatekey", "clientsecret", "controllersecret", "token", "challenge"} {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

func maskEmail(value string) string {
	at := strings.LastIndex(value, "@")
	if at <= 0 || at == len(value)-1 {
		return redactedValue
	}
	local := []rune(value[:at])
	if len(local) == 0 {
		return redactedValue
	}
	return string(local[0]) + "***@" + value[at+1:]
}

func recordMap(value any) (map[string]any, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	return result, nil
}

// Export builds a redacted diagnostics bundle and optionally writes it to the
// configured download directory with owner-only permissions.
func (doctor *Doctor) Export(ctx context.Context, saveToDisk bool) (ExportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	exportedAt := doctor.now().UTC()
	report := doctor.Check(ctx)
	bundle := map[string]any{
		"schemaVersion": 1,
		"exportedAt":    exportedAt.Format(time.RFC3339),
		"application": map[string]any{
			"name":         "Soha",
			"version":      doctor.appVersion,
			"platform":     doctor.platform,
			"architecture": doctor.arch,
		},
		"server": map[string]any{
			"url":         RedactString(doctor.serverURL),
			"hostedAlias": doctor.hostedAlias,
		},
		"report": report,
	}

	if doctor.runtimeStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		status, err := doctor.runtimeStatus(probeCtx)
		cancel()
		if err != nil {
			bundle["runtime"] = map[string]any{"error": errSummary(err)}
		} else {
			bundle["runtime"] = runtimeDiagnosticSummary(status)
		}
	}
	if doctor.interceptionStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		status, err := doctor.interceptionStatus(probeCtx)
		cancel()
		if err != nil {
			bundle["interception"] = map[string]any{"error": errSummary(err)}
		} else {
			bundle["interception"] = interceptionDiagnosticSummary(status)
		}
	}
	if doctor.admissionStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		status, err := doctor.admissionStatus(probeCtx)
		cancel()
		if err != nil {
			bundle["admission"] = map[string]any{"error": errSummary(err)}
		} else {
			bundle["admission"] = admissionDiagnosticSummary(status)
		}
	}
	if doctor.enrollmentStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		status, err := doctor.enrollmentStatus(probeCtx)
		cancel()
		if err != nil {
			bundle["enrollment"] = map[string]any{"error": errSummary(err)}
		} else {
			bundle["enrollment"] = status
		}
	}
	bundle["logs"] = diagnosticLogSummary(doctor.logDirectory)

	generic, err := recordMap(bundle)
	if err != nil {
		return ExportResult{}, fmt.Errorf("encode diagnostics bundle: %w", err)
	}
	sanitized, ok := RedactValue(generic).(map[string]any)
	if !ok {
		return ExportResult{}, errors.New("sanitize diagnostics bundle")
	}
	result := ExportResult{
		ExportedAt: exportedAt.Format(time.RFC3339),
		Bundle:     sanitized,
	}
	if !saveToDisk {
		return result, nil
	}
	if strings.TrimSpace(doctor.downloadDir) == "" {
		return result, errors.New("diagnostics download directory is unavailable")
	}
	path, name, err := writeDiagnosticBundle(doctor.downloadDir, exportedAt, sanitized)
	if err != nil {
		return result, err
	}
	result.FilePath = path
	result.FileName = name
	return result, nil
}

func runtimeDiagnosticSummary(status endpointservice.Status) map[string]any {
	sessionActive := status.SessionID != "" && status.State == "connected"
	summary := map[string]any{
		"state":         status.State,
		"phase":         status.Phase,
		"gatewayId":     status.GatewayID,
		"mihomoMode":    status.MihomoMode,
		"sessionActive": sessionActive,
		"diagnostic":    RedactString(status.Diagnostic),
	}
	if status.SessionValidUntil != nil {
		summary["sessionValidUntil"] = status.SessionValidUntil.UTC().Format(time.RFC3339)
	}
	return summary
}

func interceptionDiagnosticSummary(status endpointservice.InterceptionStatus) map[string]any {
	return map[string]any{
		"generation":         status.Generation,
		"state":              status.State,
		"reasonCode":         status.ReasonCode,
		"desiredSystemProxy": status.DesiredSystemProxy,
		"desiredTUN":         status.DesiredTUN,
		"systemProxy":        status.SystemProxy,
		"tun":                status.TUN,
		"cleanupPending":     status.CleanupPending,
	}
}

func admissionDiagnosticSummary(status endpointservice.AdmissionStatus) map[string]any {
	profiles := make([]map[string]any, 0, len(status.Profiles))
	for _, profile := range status.Profiles {
		profiles = append(profiles, map[string]any{
			"id":           profile.ID,
			"siteId":       profile.SiteID,
			"accessMedium": profile.AccessMedium,
			"state":        profile.State,
			"eapMethod":    profile.EAPMethod,
			"innerMethod":  profile.InnerMethod,
			"supported":    profile.Supported,
		})
	}
	summary := map[string]any{
		"supported":  status.Supported,
		"profiles":   profiles,
		"diagnostic": RedactString(status.Diagnostic),
	}
	if !status.CertificateUntil.IsZero() {
		summary["certificateUntil"] = status.CertificateUntil.UTC().Format(time.RFC3339)
	}
	if !status.ValidUntil.IsZero() {
		summary["validUntil"] = status.ValidUntil.UTC().Format(time.RFC3339)
	}
	return summary
}

func diagnosticLogSummary(directory string) map[string]any {
	summary := map[string]any{
		"lineLimit":   maxLogTailLines,
		"byteLimit":   maxLogTailBytes,
		"recordCount": 0,
	}
	if strings.TrimSpace(directory) == "" {
		summary["error"] = "log_directory_unavailable"
		return summary
	}
	files := make([]any, 0, len(appLogNames))
	remaining := maxLogTailLines
	recordCount := 0
	readFailure := false
	for _, name := range appLogNames {
		if remaining <= 0 {
			break
		}
		records, found, err := readAppLogRecords(filepath.Join(directory, name), remaining, maxLogTailBytes)
		if err != nil {
			readFailure = true
			continue
		}
		if !found {
			continue
		}
		if _, ok := summary["fileName"]; !ok {
			summary["fileName"] = name
		}
		files = append(files, map[string]any{"fileName": name, "records": records})
		recordCount += len(records)
		remaining -= len(records)
	}
	if len(files) == 0 {
		if readFailure {
			summary["error"] = "log_export_unavailable"
		} else {
			summary["error"] = "log_file_not_found"
		}
		return summary
	}
	summary["files"] = files
	summary["recordCount"] = recordCount
	return summary
}

func readAppLogRecords(path string, maxRecords, maxBytes int) ([]map[string]string, bool, error) {
	if maxRecords <= 0 || maxBytes <= 0 {
		return []map[string]string{}, false, nil
	}
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return []map[string]string{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !before.Mode().IsRegular() {
		return []map[string]string{}, false, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = file.Close() }()
	after, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return []map[string]string{}, false, nil
	}
	offset := after.Size() - int64(maxBytes)
	if offset < 0 {
		offset = 0
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return nil, false, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)))
	if err != nil {
		return nil, false, err
	}
	if offset > 0 {
		newline := bytes.IndexByte(raw, '\n')
		if newline < 0 {
			return []map[string]string{}, true, nil
		}
		raw = raw[newline+1:]
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		newline := bytes.LastIndexByte(raw, '\n')
		if newline < 0 {
			return []map[string]string{}, true, nil
		}
		raw = raw[:newline+1]
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	if len(lines) > maxRecords {
		lines = lines[len(lines)-maxRecords:]
	}
	records := make([]map[string]string, 0, len(lines))
	for _, line := range lines {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 || len(line) > maxLogRecordBytes {
			continue
		}
		record, ok := parseAppLogRecord(line)
		if ok {
			records = append(records, record)
		}
	}
	return records, true, nil
}

func parseAppLogRecord(line []byte) (map[string]string, bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil || raw == nil {
		return nil, false
	}
	timestamp := jsonString(raw["timestamp"])
	parsed, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return nil, false
	}
	level := strings.ToLower(jsonString(raw["level"]))
	switch level {
	case "debug", "info", "warn", "error":
	default:
		return nil, false
	}
	record := map[string]string{
		"timestamp": parsed.UTC().Format(time.RFC3339Nano),
		"level":     level,
	}
	if event := safeLogIdentifier(jsonString(raw["event"])); strings.HasPrefix(event, "app.") {
		record["event"] = event
	}
	if component := safeLogIdentifier(jsonString(raw["component"])); component != "" {
		if _, ok := appLogComponents[component]; ok {
			record["component"] = component
		}
	}
	return record, true
}

func jsonString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func safeLogIdentifier(value string) string {
	if len(value) == 0 || len(value) > 96 || !logIdentifierPattern.MatchString(value) {
		return ""
	}
	return value
}

func writeDiagnosticBundle(directory string, exportedAt time.Time, bundle map[string]any) (string, string, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", "", fmt.Errorf("create diagnostics directory: %w", err)
	}
	payload, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", "", fmt.Errorf("encode diagnostics file: %w", err)
	}
	payload = append(payload, '\n')
	base := diagnosticPrefix + exportedAt.Format("20060102-150405")
	for attempt := 0; attempt < 100; attempt++ {
		name := base + ".json"
		if attempt > 0 {
			name = fmt.Sprintf("%s-%d.json", base, attempt+1)
		}
		path := filepath.Join(directory, name)
		file, err := privatefile.CreateExclusive(path, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", "", fmt.Errorf("create diagnostics file: %w", err)
		}
		if _, err := file.Write(payload); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return "", "", fmt.Errorf("write diagnostics file: %w", err)
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(path)
			return "", "", fmt.Errorf("close diagnostics file: %w", err)
		}
		return path, name, nil
	}
	return "", "", errors.New("diagnostics file name limit reached")
}
