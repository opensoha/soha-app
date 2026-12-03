package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNetworkServiceAuthorizationRejectsForeignOriginAndInvalidAction(t *testing.T) {
	for _, fixture := range []struct {
		origin, action string
		status         int
	}{
		{"https://outside.example", "enable", http.StatusForbidden},
		{"http://wails.localhost", "arbitrary", http.StatusBadRequest},
	} {
		request := httptest.NewRequest(http.MethodPost, "http://wails.localhost/app/v1/network/service-authorization",
			strings.NewReader(`{"action":"`+fixture.action+`"}`))
		request.Header.Set("Origin", fixture.origin)
		request.Header.Set("Content-Type", "application/json")
		writer := httptest.NewRecorder()
		(&appRuntime{}).ServeHTTP(writer, request)
		if writer.Code != fixture.status {
			t.Fatalf("%s: got HTTP %d, want %d", fixture.action, writer.Code, fixture.status)
		}
	}
}
