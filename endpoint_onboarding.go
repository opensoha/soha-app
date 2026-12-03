package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/opensoha/soha-app/internal/endpointservice"
)

const endpointOnboardingBase = "/network-access/endpoint-onboarding"

func isNativeEndpointOnboardingPath(rawPath string) bool {
	clean := path.Clean(rawPath)
	return strings.HasPrefix(clean, apiPrefix+endpointOnboardingBase+"/requests/") && (strings.HasSuffix(clean, "/authorization") || strings.HasSuffix(clean, "/handoff")) ||
		strings.HasPrefix(clean, apiPrefix+"/public"+endpointOnboardingBase+"/requests/") && strings.HasSuffix(clean, "/certificates")
}

type endpointOnboardingView struct {
	State string `json:"state"`
	Code  string `json:"code,omitempty"`
}

type onboardingRemoteRequest struct {
	ID           string `json:"id"`
	DeviceID     string `json:"deviceId"`
	UserID       string `json:"userId"`
	ServerOrigin string `json:"serverOrigin"`
	RuntimeID    string `json:"runtimeId"`
	Status       string `json:"status"`
	Blocked      bool   `json:"blocked"`
}

type onboardingCoreCall struct{ meshCoreCall }

type onboardingCoreError struct {
	status int
	code   string
}

func (e *onboardingCoreError) Error() string { return "Core endpoint onboarding request failed" }

func (h *appHost) handleEndpointOnboarding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !validateHostMutation(w, r) {
		return
	}
	var input struct {
		Action string `json:"action"`
	}
	if decodeRequestJSON(r, &input) != nil || (input.Action != "sync" && input.Action != "remove" && input.Action != "restart" && input.Action != "handoff") {
		writeError(w, http.StatusBadRequest, "invalid_request", "Endpoint onboarding action is invalid")
		return
	}
	if h.networkDisabled || h.appInfo.Platform != "windows" && h.appInfo.Platform != "darwin" && h.appInfo.Platform != "linux" {
		writeData(w, http.StatusOK, endpointOnboardingView{State: "unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	h.endpointOnboardingMu.Lock()
	defer h.endpointOnboardingMu.Unlock()
	scope, target := h.nativeUIScopeSnapshot(), h.target.Load()
	call := onboardingCoreCall{meshCoreCall{h: h, ctx: ctx, scope: scope, target: target, authorization: r.Header.Get("Authorization")}}
	if !call.current() || scope.SessionID == "" || target.Scheme != "https" || scope.ServerURL != target.String() || !bearerMatchesEndpointSession(call.authorization, scope) || h.appInfo.DeviceID == "" {
		writeData(w, http.StatusOK, endpointOnboardingView{State: "unavailable", Code: "endpoint_onboarding_invalid_session"})
		return
	}
	var account struct {
		UserID string `json:"userId"`
	}
	if err := call.do(http.MethodGet, "/auth/me", nil, &account); err != nil || account.UserID != scope.UserID {
		writeData(w, http.StatusOK, endpointOnboardingView{State: "unavailable", Code: "endpoint_onboarding_invalid_session"})
		return
	}
	origin, err := endpointservice.NormalizeOnboardingOrigin(scope.ServerURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "endpoint_onboarding_invalid_origin", "Endpoint onboarding requires HTTPS")
		return
	}
	binding := endpointservice.OnboardingBinding{ServerOrigin: origin, UserID: scope.UserID, SessionID: scope.SessionID, DeviceID: h.appInfo.DeviceID}
	view, err := runNativeEndpointOnboarding(call, binding, input.Action, endpointservice.CallOnboardingIPC)
	if !call.current() {
		writeError(w, http.StatusUnauthorized, "endpoint_onboarding_invalid_session", "The authenticated app session changed")
		return
	}
	if err != nil {
		view = endpointOnboardingErrorView(err)
	}
	writeData(w, http.StatusOK, view)
}

// The matching claims are checked against the native login. The same bearer is
// then authenticated by Core before any local enrollment side effects.
func bearerMatchesEndpointSession(authorization string, scope nativeUIScope) bool {
	token, ok := strings.CutPrefix(authorization, "Bearer ")
	if !ok || len(token) > 32<<10 || strings.Count(token, ".") != 2 {
		return false
	}
	parts := strings.SplitN(token, ".", 3)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Subject string `json:"sub"`
		Session string `json:"sid"`
	}
	return json.Unmarshal(raw, &claims) == nil && claims.Subject == scope.UserID && claims.Session == scope.SessionID
}

type endpointOnboardingIPC func(context.Context, string, endpointservice.OnboardingInput) (endpointservice.OnboardingReceipt, error)

func runNativeEndpointOnboarding(call onboardingCoreCall, binding endpointservice.OnboardingBinding, action string, pipe endpointOnboardingIPC) (endpointOnboardingView, error) {
	local := endpointservice.OnboardingInput{Binding: binding}
	send := func(action string) (endpointservice.OnboardingReceipt, error) {
		if !call.current() {
			return endpointservice.OnboardingReceipt{}, errors.New("app session changed")
		}
		return pipe(call.ctx, action, local)
	}
	handoff := func() (endpointOnboardingView, error) {
		proof, err := send(endpointservice.OnboardingHandoffInspect)
		if err != nil {
			return endpointOnboardingView{}, err
		}
		if !validOnboardingUUID(proof.RequestID) || proof.RuntimeID == "" || proof.Challenge == "" {
			return endpointOnboardingView{}, errors.New("invalid local endpoint handoff proof")
		}
		body := map[string]string{"deviceId": binding.DeviceID, "challenge": proof.Challenge}
		if err := call.do(http.MethodPost, endpointOnboardingBase+"/requests/"+proof.RequestID+"/handoff", body, nil); err != nil {
			return endpointOnboardingView{}, err
		}
		local.RequestID, local.RuntimeID, local.HandoffChallenge = proof.RequestID, proof.RuntimeID, proof.Challenge
		_, err = send(endpointservice.OnboardingHandoffComplete)
		return endpointOnboardingView{State: "working"}, err
	}
	if action == "handoff" {
		return handoff()
	}
	// The signed pipe is authoritative for whichever binding is installed.
	receipt, err := send(endpointservice.OnboardingInspect)
	if err != nil {
		var ipcErr *endpointservice.IPCError
		if action == "sync" && errors.As(err, &ipcErr) && ipcErr.Code == "endpoint_onboarding_owner_conflict" {
			// Core may have transferred ownership before the prior App lost the
			// reply or exited. The protected proof is still available locally.
			if view, handoffErr := handoff(); handoffErr == nil {
				return view, nil
			}
		}
		return endpointOnboardingView{}, err
	}
	if receipt.State == "removed" && receipt.RequestID == "" {
		if action != "restart" {
			return endpointOnboardingView{State: "removed"}, nil
		}
		if _, err := send(endpointservice.OnboardingReopen); err != nil {
			return endpointOnboardingView{}, err
		}
	}
	if receipt.State == "recovery_required" && action == "sync" {
		return endpointOnboardingView{State: "recovery_required"}, nil
	}
	if action == "remove" && !receipt.Submitted && receipt.RequestID == "" {
		_, err := send(endpointservice.OnboardingCancel)
		return endpointOnboardingView{State: "removed"}, err
	}
	if receipt.RequestID == "" && receipt.Challenge == "" {
		receipt, err = send(endpointservice.OnboardingBegin)
		if err != nil {
			return endpointOnboardingView{}, err
		}
	}
	var remote onboardingRemoteRequest
	if receipt.RequestID == "" {
		local.Submitting = true
		if _, err := send(endpointservice.OnboardingBegin); err != nil {
			return endpointOnboardingView{}, err
		}
		local.Submitting = false
		body := map[string]any{"deviceId": binding.DeviceID, "serverOrigin": binding.ServerOrigin,
			"controlKeyFingerprint": receipt.ControlKeyFingerprint, "ingestKeyFingerprint": receipt.IngestKeyFingerprint,
			"challenge": receipt.Challenge, "idempotencyKey": receipt.IdempotencyKey}
		if receipt.UnixUID != 0 && receipt.WindowsSID == "" {
			body["unixUid"] = receipt.UnixUID
		} else if receipt.UnixUID == 0 && receipt.WindowsSID != "" {
			body["windowsSid"] = receipt.WindowsSID
		} else {
			return endpointOnboardingView{}, errors.New("endpoint onboarding requires a native peer identity")
		}
		err = call.do(http.MethodPost, endpointOnboardingBase+"/requests", body, &remote)
	} else if validOnboardingUUID(receipt.RequestID) {
		err = call.do(http.MethodGet, endpointOnboardingBase+"/requests/"+receipt.RequestID, nil, &remote)
	} else {
		return endpointOnboardingView{}, errors.New("invalid local endpoint request ID")
	}
	if err != nil {
		return endpointOnboardingView{}, err
	}
	if !remote.matches(binding, receipt) {
		return endpointOnboardingView{}, errors.New("the Core endpoint request binding changed")
	}
	local.RequestID, local.RuntimeID, local.RemoteStatus = remote.ID, remote.RuntimeID, remote.Status
	needsBinding := receipt.RequestID == ""
	if needsBinding {
		if _, err := send(endpointservice.OnboardingBegin); err != nil {
			return endpointOnboardingView{}, err
		}
	}
	if action == "restart" && remote.Status == "revoked" && !remote.Blocked {
		local.Unblocked = true
		if _, err := send(endpointservice.OnboardingReopen); err != nil {
			return endpointOnboardingView{}, err
		}
		return endpointOnboardingView{State: "working"}, nil
	}
	restart := action == "restart" && (receipt.State == "recovery_required" || remote.Status == "expired" || remote.Status == "removed")
	if action == "remove" || restart || remote.Status == "removed" {
		if remote.Status != "removed" {
			var removed onboardingRemoteRequest
			if err := call.do(http.MethodPost, endpointOnboardingBase+"/devices/"+remote.ID+"/remove", nil, &removed); err != nil {
				return endpointOnboardingView{}, err
			}
			if !removed.matches(binding, endpointservice.OnboardingReceipt{RequestID: remote.ID, RuntimeID: remote.RuntimeID}) || removed.Status != "removed" {
				return endpointOnboardingView{}, errors.New("the Core did not confirm endpoint removal")
			}
		}
		local.RemoteStatus = "removed"
		remove := endpointservice.OnboardingCancel
		if receipt.Active {
			remove = endpointservice.OnboardingUnenroll
		}
		_, err := send(remove)
		if err == nil && restart {
			local = endpointservice.OnboardingInput{Binding: binding}
			_, err = send(endpointservice.OnboardingReopen)
			return endpointOnboardingView{State: "working"}, err
		}
		return endpointOnboardingView{State: "removed"}, err
	}
	if remote.Blocked || remote.Status == "revoked" {
		if receipt.Active {
			if _, err := send(endpointservice.OnboardingBegin); err != nil {
				return endpointOnboardingView{}, err
			}
		}
		return endpointOnboardingView{State: "revoked"}, nil
	}
	if !needsBinding {
		if _, err := send(endpointservice.OnboardingBegin); err != nil {
			return endpointOnboardingView{}, err
		}
	}
	if receipt.Active || remote.Status != "approved" && remote.Status != "issued" && remote.Status != "enrolled" {
		return endpointOnboardingView{State: remote.Status}, nil
	}
	if receipt.ResumeAuthorization {
		resumed, err := send(endpointservice.OnboardingAuthorize)
		var ipcErr *endpointservice.IPCError
		if err == nil || !errors.As(err, &ipcErr) || ipcErr.Code != "endpoint_onboarding_authorization_expired" {
			return endpointOnboardingView{State: resumed.State}, err
		}
	}
	var authorization struct {
		Authorization string    `json:"authorization"`
		ExpiresAt     time.Time `json:"expiresAt"`
	}
	if err := call.do(http.MethodPost, endpointOnboardingBase+"/requests/"+remote.ID+"/authorization", nil, &authorization); err != nil {
		return endpointOnboardingView{}, err
	}
	if authorization.Authorization == "" || !time.Now().Before(authorization.ExpiresAt) {
		return endpointOnboardingView{}, errors.New("the Core endpoint authorization expired")
	}
	local.Authorization = authorization.Authorization
	receipt, err = send(endpointservice.OnboardingAuthorize)
	return endpointOnboardingView{State: receipt.State}, err
}

func validOnboardingUUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id.String() == raw
}

func (remote onboardingRemoteRequest) matches(binding endpointservice.OnboardingBinding, current endpointservice.OnboardingReceipt) bool {
	return validOnboardingUUID(remote.ID) && remote.RuntimeID != "" && remote.UserID == binding.UserID && remote.DeviceID == binding.DeviceID &&
		remote.ServerOrigin == binding.ServerOrigin && (current.RequestID == "" || (remote.ID == current.RequestID && remote.RuntimeID == current.RuntimeID))
}

func (call onboardingCoreCall) do(method, path string, input any, result any) error {
	if !call.current() {
		return errors.New("app session changed")
	}
	target := *call.target
	target.Path = apiPrefix + path
	var body io.Reader
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(call.ctx, method, target.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", call.authorization)
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *call.h.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if result == nil && response.StatusCode == http.StatusNoContent {
		if !call.current() {
			return errors.New("app session changed")
		}
		return nil
	}
	envelope := struct {
		Success bool `json:"success"`
		Data    any  `json:"data"`
		Error   struct {
			Code string `json:"code"`
		} `json:"error"`
	}{Data: result}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 32<<10))
	decodeErr := decoder.Decode(&envelope)
	if !call.current() {
		return errors.New("app session changed")
	}
	if result == nil || response.StatusCode != http.StatusOK {
		return &onboardingCoreError{status: response.StatusCode, code: envelope.Error.Code}
	}
	if decodeErr != nil || !envelope.Success || envelope.Data == nil || ensureJSONEOF(decoder) != nil {
		return errors.New("invalid Core endpoint onboarding response")
	}
	return nil
}

func endpointOnboardingErrorView(err error) endpointOnboardingView {
	var ipcErr *endpointservice.IPCError
	if errors.As(err, &ipcErr) {
		switch ipcErr.Code {
		case "endpoint_onboarding_owner_conflict", "endpoint_onboarding_session_changed":
			return endpointOnboardingView{State: "conflict", Code: ipcErr.Code}
		case "endpoint_onboarding_untrusted_app", "endpoint_onboarding_unavailable", "endpoint_not_enrolled", "operation_failed":
			return endpointOnboardingView{State: "unavailable", Code: ipcErr.Code}
		default:
			return endpointOnboardingView{State: "offline", Code: ipcErr.Code}
		}
	}
	var coreErr *onboardingCoreError
	if errors.As(err, &coreErr) && coreErr.status < 500 {
		code := coreErr.code
		if !strings.HasPrefix(code, "endpoint_onboarding_") || len(code) > 80 || strings.Trim(code, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			code = "endpoint_onboarding_rejected"
		}
		return endpointOnboardingView{State: "rejected", Code: code}
	}
	return endpointOnboardingView{State: "offline", Code: "endpoint_onboarding_unavailable"}
}
