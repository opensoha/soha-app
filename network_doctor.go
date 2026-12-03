package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/opensoha/soha-app/internal/endpointservice"
	"github.com/opensoha/soha-app/internal/networkdoctor"
)

type networkDoctorRunner interface {
	Check(context.Context) networkdoctor.DoctorReport
	Heal(context.Context) networkdoctor.HealReport
	Export(context.Context, bool) (networkdoctor.ExportResult, error)
}

func (runtimeAPI *appRuntime) handleNetworkDoctor(writer http.ResponseWriter, request *http.Request, action string) {
	factory := runtimeAPI.networkDoctorFactory
	if factory == nil {
		writeError(writer, http.StatusServiceUnavailable, "network_doctor_unavailable", "本机网络自检不可用")
		return
	}
	if action == "heal" {
		if !runtimeAPI.networkDoctorMu.TryLock() {
			writeError(writer, http.StatusConflict, "network_doctor_busy", "网络自愈正在进行，请稍后重试")
			return
		}
		defer runtimeAPI.networkDoctorMu.Unlock()
	}
	var input struct {
		SaveToDisk bool `json:"saveToDisk"`
	}
	if action == "export" {
		if err := decodeRequestJSON(request, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_network_doctor_request", "诊断导出参数无效")
			return
		}
	}
	runner := factory()
	if runner == nil {
		writeError(writer, http.StatusServiceUnavailable, "network_doctor_unavailable", "本机网络自检不可用")
		return
	}
	timeout := 45 * time.Second
	if action == "heal" {
		timeout = 90 * time.Second
	} else if action == "export" {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(request.Context(), timeout)
	defer cancel()
	switch action {
	case "heal":
		writeRuntimeJSON(writer, http.StatusOK, runner.Heal(ctx))
	case "export":
		result, err := runner.Export(ctx, input.SaveToDisk)
		if err != nil {
			logNetworkDoctorFailure(action, err)
			writeError(writer, http.StatusInternalServerError, "network_doctor_export_failed", "诊断导出未完成，请检查下载目录后重试")
			return
		}
		writeRuntimeJSON(writer, http.StatusOK, result)
	default:
		writeRuntimeJSON(writer, http.StatusOK, runner.Check(ctx))
	}
}

func logNetworkDoctorFailure(action string, err error) {
	attrs := []any{
		"component", "network",
		"event", "app.network.doctor.failed",
		"action", action,
		"error_type", logErrorType(err),
	}
	if errors.Is(err, context.DeadlineExceeded) {
		attrs = append(attrs, "timeout", true)
	}
	appLog.Warn("network doctor request failed", attrs...)
}

func newNetworkDoctor(runtimeAPI *appRuntime, host *appHost) networkDoctorRunner {
	target := host.target.Load()
	serverURL := ""
	if target != nil {
		serverURL = target.String()
	}
	hostedAlias := ""
	if allocation := host.hostedAllocationSnapshot(); allocation != nil {
		hostedAlias = allocation.Alias
	}
	runtimeCall := runtimeAPI.networkCall
	if runtimeCall == nil {
		runtimeCall = endpointservice.CallIPC
	}
	mihomoCall := runtimeAPI.networkMihomoCall
	if mihomoCall == nil {
		mihomoCall = endpointservice.CallMihomoIPC
	}
	admissionCall := runtimeAPI.networkAdmissionCall
	if admissionCall == nil {
		admissionCall = endpointservice.CallAdmissionIPC
	}
	interceptionCall := runtimeAPI.networkInterceptionCall
	return networkdoctor.NewDoctor(networkdoctor.Options{
		AppVersion:    runtimeAPI.version,
		ServerURL:     serverURL,
		HostedAlias:   hostedAlias,
		DeviceID:      runtimeAPI.deviceID,
		ExecutableDir: runtimeAPI.executableDir,
		DownloadDir:   runtimeAPI.downloadDir,
		LogDirectory:  runtimeAPI.logDirectory,
		RuntimeStatus: func(ctx context.Context) (endpointservice.Status, error) {
			return runtimeCall(ctx, "status", nil)
		},
		MihomoStatus: func(ctx context.Context) (endpointservice.MihomoAppStatus, error) {
			return mihomoCall(ctx, "mihomo_status", nil)
		},
		AdmissionStatus: func(ctx context.Context) (endpointservice.AdmissionStatus, error) {
			return admissionCall(ctx, "admission_status", nil)
		},
		InterceptionStatus: func(ctx context.Context) (endpointservice.InterceptionStatus, error) {
			return runtimeAPI.localInterception(ctx, nil)
		},
		ResetInterception: func(ctx context.Context, generation uint64) (endpointservice.InterceptionStatus, error) {
			if interceptionCall == nil {
				return endpointservice.InterceptionStatus{}, errors.New("local interception reset is unavailable")
			}
			return runtimeAPI.localInterception(ctx, &endpointservice.InterceptionIntent{
				RequestID:          uuid.NewString(),
				ExpectedGeneration: generation,
				SystemProxy:        false,
				TUN:                false,
			})
		},
		RefreshRuntime: func(ctx context.Context) (string, error) {
			status, err := runtimeCall(ctx, "status", nil)
			if err != nil {
				return "", err
			}
			if status.MihomoMode == "app_subscription" {
				_, _ = mihomoCall(ctx, "mihomo_refresh", nil)
			}
			return status.State, nil
		},
		EnrollmentStatus: func(ctx context.Context) (networkdoctor.EnrollmentSnapshot, error) {
			scope, currentTarget := host.nativeUIScopeSnapshot(), host.target.Load()
			if currentTarget == nil || currentTarget.Scheme != "https" || scope.ServerURL != currentTarget.String() ||
				!scope.Authenticated || scope.SessionID == "" || runtimeAPI.deviceID == "" {
				return networkdoctor.EnrollmentSnapshot{}, errors.New("endpoint enrollment inspection is unavailable")
			}
			origin, err := endpointservice.NormalizeOnboardingOrigin(scope.ServerURL)
			if err != nil {
				return networkdoctor.EnrollmentSnapshot{}, err
			}
			receipt, err := endpointservice.CallOnboardingIPC(ctx, endpointservice.OnboardingInspect, endpointservice.OnboardingInput{
				Binding: endpointservice.OnboardingBinding{
					ServerOrigin: origin,
					UserID:       scope.UserID,
					SessionID:    scope.SessionID,
					DeviceID:     runtimeAPI.deviceID,
				},
			})
			if err != nil {
				return networkdoctor.EnrollmentSnapshot{}, err
			}
			if host.nativeUIScopeSnapshot() != scope || host.target.Load() != currentTarget {
				return networkdoctor.EnrollmentSnapshot{}, errors.New("app session changed during enrollment inspection")
			}
			return networkdoctor.EnrollmentSnapshot{
				State:               strings.TrimSpace(receipt.State),
				Active:              receipt.Active,
				Submitted:           receipt.Submitted,
				ResumeAuthorization: receipt.ResumeAuthorization,
			}, nil
		},
	})
}
