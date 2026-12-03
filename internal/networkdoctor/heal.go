package networkdoctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

const dnsFlushTimeout = 6 * time.Second

func (doctor *Doctor) Heal(ctx context.Context) HealReport {
	if ctx == nil {
		ctx = context.Background()
	}
	steps := []HealStepResult{
		doctor.healInterception(ctx),
		doctor.healDNSCache(ctx),
		doctor.recoverRuntime(ctx),
	}
	postCheck := doctor.Check(ctx)
	steps = append(steps, HealStepResult{
		Step:       "reverify_connectivity",
		Status:     "completed",
		Summary:    "Post-heal diagnostics completed with overall status " + string(postCheck.OverallStatus) + ".",
		DurationMs: 0,
	})
	overall := postCheck.OverallStatus
	for _, step := range steps {
		if step.Status == "failed" {
			overall = CheckError
			break
		}
	}
	return HealReport{
		HealedAt:      doctor.now().UTC().Format(time.RFC3339),
		OverallStatus: overall,
		Steps:         steps,
		PostCheck:     postCheck,
	}
}

func (doctor *Doctor) healInterception(ctx context.Context) (step HealStepResult) {
	started := doctor.now()
	step = HealStepResult{Step: "reset_local_interception"}
	defer func() { step.DurationMs = elapsedMilliseconds(started, doctor.now()) }()

	if doctor.interceptionStatus == nil {
		step.Status = "skipped"
		step.Summary = "Local proxy interception status is unavailable; no reset was attempted."
		return step
	}
	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	status, err := doctor.interceptionStatus(probeCtx)
	cancel()
	if err != nil {
		step.Status = "skipped"
		if errors.Is(err, endpointservice.ErrIPCUnsupported) {
			step.Summary = "Local proxy interception is not supported on this platform."
		} else {
			step.Summary = "Local proxy interception status could not be read; no reset was attempted."
		}
		return step
	}
	if !interceptionNeedsReset(status) {
		step.Status = "skipped"
		step.Summary = "Local proxy interception is healthy; reset was not needed."
		return step
	}
	if doctor.resetInterception == nil {
		step.Status = "skipped"
		step.Summary = "Local proxy interception requires reset, but the reset callback is unavailable."
		return step
	}
	resetCtx, resetCancel := context.WithTimeout(ctx, defaultProbeTimeout)
	updated, resetErr := doctor.resetInterception(resetCtx, status.Generation)
	resetCancel()
	if resetErr != nil {
		step.Status = "failed"
		step.Summary = "Local proxy interception reset did not complete. Reopen the proxy panel and retry."
		return step
	}
	step.Status = "completed"
	step.Summary = fmt.Sprintf("Local proxy interception reset from %s to %s.", status.State, updated.State)
	return step
}

func interceptionNeedsReset(status endpointservice.InterceptionStatus) bool {
	switch status.State {
	case "cleanup_pending", "failed", "suspended":
		return true
	}
	return status.CleanupPending
}

func (doctor *Doctor) healDNSCache(ctx context.Context) (step HealStepResult) {
	started := doctor.now()
	step = HealStepResult{Step: "flush_dns_cache"}
	defer func() { step.DurationMs = elapsedMilliseconds(started, doctor.now()) }()

	name, args := dnsFlushCommand(doctor.platform)
	if name == "" {
		step.Status = "skipped"
		step.Summary = "DNS cache flush is not supported on this platform."
		return step
	}
	if doctor.runCommand == nil {
		step.Status = "skipped"
		step.Summary = "DNS cache flush is unavailable in this build."
		return step
	}
	flushCtx, cancel := context.WithTimeout(ctx, dnsFlushTimeout)
	output, err := doctor.runCommand(flushCtx, name, args...)
	cancel()
	if err != nil {
		step.Status = "skipped"
		step.Summary = dnsFlushSkipSummary(name, err)
		return step
	}
	step.Status = "completed"
	step.Summary = "Operating system DNS cache was flushed."
	if trimmed := strings.TrimSpace(RedactString(output)); trimmed != "" {
		step.Summary += " " + firstLine(trimmed)
	}
	return step
}

func dnsFlushCommand(platform string) (string, []string) {
	switch platform {
	case "darwin":
		return "dscacheutil", []string{"-flushcache"}
	case "windows":
		return "ipconfig", []string{"/flushdns"}
	case "linux":
		return "resolvectl", []string{"flush-caches"}
	default:
		return "", nil
	}
}

func dnsFlushSkipSummary(command string, err error) string {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return fmt.Sprintf("DNS cache flush skipped because %s is unavailable.", command)
	}
	if errors.Is(err, os.ErrPermission) {
		return "DNS cache flush skipped because the operating system denied permission."
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{"permission denied", "operation not permitted", "not found", "requires root", "must be root", "access is denied"} {
		if strings.Contains(lower, marker) {
			return "DNS cache flush skipped because permission or the required tool is unavailable."
		}
	}
	return "DNS cache flush skipped because the operating system command did not complete."
}

func (doctor *Doctor) recoverRuntime(ctx context.Context) (step HealStepResult) {
	started := doctor.now()
	step = HealStepResult{Step: "recover_vpn_proxy_session"}
	defer func() { step.DurationMs = elapsedMilliseconds(started, doctor.now()) }()

	if doctor.runtimeStatus == nil && doctor.mihomoStatus == nil {
		step.Status = "skipped"
		step.Summary = "VPN and proxy runtime status is unavailable; no refresh was attempted."
		return step
	}
	needsRefresh := false
	runtimeMode := ""
	if doctor.runtimeStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		status, statusErr := doctor.runtimeStatus(probeCtx)
		cancel()
		if errors.Is(statusErr, endpointservice.ErrIPCUnsupported) {
			step.Status = "skipped"
			step.Summary = "VPN and proxy runtime recovery is not supported on this platform."
			return step
		}
		runtimeMode = status.MihomoMode
		needsRefresh = statusErr != nil || status.State == "degraded"
	}
	if doctor.mihomoStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		mihomo, mihomoErr := doctor.mihomoStatus(probeCtx)
		cancel()
		if mihomoErr != nil || (runtimeMode == "app_subscription" && !mihomo.Configured) {
			needsRefresh = true
		}
	}
	if !needsRefresh {
		step.Status = "skipped"
		step.Summary = "VPN and proxy runtime is healthy; session refresh was not needed."
		return step
	}
	if doctor.refreshRuntime == nil {
		step.Status = "skipped"
		step.Summary = "VPN and proxy runtime needs recovery, but the refresh callback is unavailable."
		return step
	}
	refreshCtx, refreshCancel := context.WithTimeout(ctx, defaultProbeTimeout)
	result, refreshErr := doctor.refreshRuntime(refreshCtx)
	refreshCancel()
	if refreshErr != nil {
		step.Status = "failed"
		step.Summary = "VPN or proxy session refresh did not complete. Check Soha Network Service and retry."
		return step
	}
	step.Status = "completed"
	step.Summary = "VPN and proxy runtime refresh requested."
	if strings.TrimSpace(result) != "" {
		step.Summary += " Runtime state: " + firstLine(RedactString(result)) + "."
	}
	return step
}

func elapsedMilliseconds(started, finished time.Time) int64 {
	if finished.Before(started) {
		return 0
	}
	return finished.Sub(started).Milliseconds()
}

func firstLine(value string) string {
	for _, line := range strings.Split(value, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			runes := []rune(line)
			if len(runes) > 240 {
				return string(runes[:240]) + "..."
			}
			return line
		}
	}
	return ""
}
