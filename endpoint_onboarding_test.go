package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

func TestNativeEndpointOnboardingFencesBearerSession(t *testing.T) {
	scope := nativeUIScope{UserID: "account", SessionID: "current-login"}
	bearer := func(session string) string {
		claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"account","sid":"` + session + `"}`))
		return "Bearer header." + claims + ".signature"
	}
	if !bearerMatchesEndpointSession(bearer("current-login"), scope) {
		t.Fatal("current signed-in session did not match its bearer claims")
	}
	for _, token := range []string{bearer("different-login"), "Bearer malformed", ""} {
		if bearerMatchesEndpointSession(token, scope) {
			t.Fatal("accepted a different or malformed session bearer")
		}
	}
}

func TestNativeEndpointOnboardingDoesNotProxyAuthMaterial(t *testing.T) {
	const id = "8d6983c3-de26-4a36-9259-ce0ac56cf972"
	for _, path := range []string{
		apiPrefix + endpointOnboardingBase + "/requests/" + id + "/authorization",
		apiPrefix + endpointOnboardingBase + "/requests/" + id + "/handoff",
		apiPrefix + "/public" + endpointOnboardingBase + "/requests/" + id + "/certificates",
	} {
		r := httptest.NewRequest(http.MethodPost, "http://wails.localhost"+path, strings.NewReader("{}"))
		r.Header.Set("Origin", "http://wails.localhost")
		w := httptest.NewRecorder()
		(&appHost{}).handleAPI(w, r)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "endpoint_onboarding_native_only") {
			t.Fatalf("renderer auth material route was not blocked: %d, %s", w.Code, w.Body.String())
		}
	}
}

const onboardingTestRequest = "8d6983c3-de26-4a36-9259-ce0ac56cf972"

func newEndpointOnboardingTestCall(t *testing.T, handle http.HandlerFunc) (onboardingCoreCall, endpointservice.OnboardingBinding) {
	t.Helper()
	server := httptest.NewTLSServer(handle)
	t.Cleanup(server.Close)
	host, err := newTestAppHost(http.NotFoundHandler(), server.URL, nil, false, "test", AppInfo{})
	if err != nil {
		t.Fatal(err)
	}
	host.client = server.Client()
	host.nativeScope.Authenticated, host.nativeScope.UserID, host.nativeScope.SessionID = true, "account", "new-session"
	scope := host.nativeUIScopeSnapshot()
	return onboardingCoreCall{meshCoreCall{h: host, ctx: t.Context(), scope: scope, target: host.target.Load(), authorization: "Bearer fixture"}},
		endpointservice.OnboardingBinding{ServerOrigin: server.URL, UserID: scope.UserID, SessionID: scope.SessionID, DeviceID: "desktop"}
}

func TestNativeEndpointOnboardingRemovesPendingAfterRelogin(t *testing.T) {
	call, binding := newEndpointOnboardingTestCall(t, func(w http.ResponseWriter, r *http.Request) {
		status := "pending"
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/devices/"+onboardingTestRequest+"/remove") {
			status = "removed"
		} else if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/requests/"+onboardingTestRequest) {
			t.Errorf("unexpected Core call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": onboardingRemoteRequest{
			ID: onboardingTestRequest, RuntimeID: "runtime", DeviceID: "desktop", ServerOrigin: "https://" + r.Host, UserID: "account", Status: status,
		}})
	})
	view, err := runNativeEndpointOnboarding(call, binding, "remove", func(_ context.Context, action string, input endpointservice.OnboardingInput) (endpointservice.OnboardingReceipt, error) {
		switch action {
		case endpointservice.OnboardingInspect:
			return endpointservice.OnboardingReceipt{State: "pending", RequestID: onboardingTestRequest, RuntimeID: "runtime", Submitted: true}, nil
		case endpointservice.OnboardingCancel:
			if input.Binding.SessionID != "new-session" || input.RemoteStatus != "removed" || input.RequestID != onboardingTestRequest {
				t.Fatalf("removal was not fenced by current session and Core result: %+v", input)
			}
			return endpointservice.OnboardingReceipt{State: "removed"}, nil
		default:
			t.Fatalf("removal must not resume enrollment under its old session: %s", action)
			return endpointservice.OnboardingReceipt{}, nil
		}
	})
	if err != nil || view.State != "removed" {
		t.Fatalf("view=%+v err=%v", view, err)
	}
}

func TestNativeEndpointOnboardingHandoffRequiresCoreConfirmation(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusForbidden, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			call, binding := newEndpointOnboardingTestCall(t, func(w http.ResponseWriter, r *http.Request) {
				var body map[string]string
				if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/requests/"+onboardingTestRequest+"/handoff") ||
					json.NewDecoder(r.Body).Decode(&body) != nil || body["deviceId"] != "desktop" || body["challenge"] != "proof" {
					t.Error("Core handoff did not receive the native proof for the current device")
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(status)
			})
			completed := false
			_, err := runNativeEndpointOnboarding(call, binding, "handoff", func(_ context.Context, action string, input endpointservice.OnboardingInput) (endpointservice.OnboardingReceipt, error) {
				switch action {
				case endpointservice.OnboardingHandoffInspect:
					return endpointservice.OnboardingReceipt{RequestID: onboardingTestRequest, RuntimeID: "runtime", Challenge: "proof"}, nil
				case endpointservice.OnboardingHandoffComplete:
					completed = input.RequestID == onboardingTestRequest && input.RuntimeID == "runtime" && input.HandoffChallenge == "proof"
					return endpointservice.OnboardingReceipt{}, nil
				}
				t.Fatalf("unexpected IPC action %s", action)
				return endpointservice.OnboardingReceipt{}, nil
			})
			want := status == http.StatusNoContent
			if (err == nil) != want || completed != want {
				t.Fatalf("status=%d completed=%v err=%v", status, completed, err)
			}
		})
	}
}

func TestNativeEndpointOnboardingSyncCompletesInterruptedHandoff(t *testing.T) {
	call, binding := newEndpointOnboardingTestCall(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/requests/"+onboardingTestRequest+"/handoff") {
			t.Errorf("expected the idempotent handoff retry, got %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	completed := false
	view, err := runNativeEndpointOnboarding(call, binding, "sync", func(_ context.Context, action string, input endpointservice.OnboardingInput) (endpointservice.OnboardingReceipt, error) {
		switch action {
		case endpointservice.OnboardingInspect:
			return endpointservice.OnboardingReceipt{}, &endpointservice.IPCError{Code: "endpoint_onboarding_owner_conflict"}
		case endpointservice.OnboardingHandoffInspect:
			return endpointservice.OnboardingReceipt{RequestID: onboardingTestRequest, RuntimeID: "runtime", Challenge: "proof"}, nil
		case endpointservice.OnboardingHandoffComplete:
			completed = input.Binding == binding && input.RequestID == onboardingTestRequest && input.HandoffChallenge == "proof"
			return endpointservice.OnboardingReceipt{}, nil
		}
		t.Fatalf("unexpected IPC action %s", action)
		return endpointservice.OnboardingReceipt{}, nil
	})
	if err != nil || view.State != "working" || !completed {
		t.Fatalf("view=%+v completed=%v err=%v", view, completed, err)
	}
}
