//go:build windows

package main

import (
	"strings"
	"testing"

	"github.com/opensoha/soha-app/internal/endpointservice"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestImagePathAcceptsOnlyExactExecutable(t *testing.T) {
	for _, tc := range []struct {
		line string
		want string
	}{
		{`"D:\Company's Programs\Soha\soha-app-service.exe"`, `D:\Company's Programs\Soha\soha-app-service.exe`},
		{`D:\Apps\SOHA-APP-SERVICE.exe`, `D:\Apps\SOHA-APP-SERVICE.exe`},
		{`D:\Company Apps\Soha\soha-app-service.exe`, ""},
		{`"D:\Apps\soha-app-service.exe" start`, ""},
		{`"D:\Apps\other.exe"`, ""},
		{`"D:\Apps\..\soha-app-service.exe"`, ""},
		{`"D:\Apps\soha-app-service.exe" `, ""},
	} {
		got, err := imagePath(tc.line)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("imagePath(%q) = %q, %v, want %q", tc.line, got, err, tc.want)
		}
	}
}

func TestPreviousPinnedAppRequiresStrictInstallLineage(t *testing.T) {
	const app = `C:\Program Files\Company\Soha\soha-app.exe`
	previous := &previousService{Config: mgr.Config{BinaryPathName: `"C:\Program Files\Company\Soha\soha-app-service.exe"`}}
	config := endpointservice.Config{UIExecutable: strings.ToLower(app), StrictAdmissionUILease: true}
	if actual, err := previousPinnedApp(previous, config); actual != app || err != nil {
		t.Fatalf("expected strict predecessor, got %q, %v", actual, err)
	}
	config.UIExecutable = `C:\Program Files\Other\soha-app.exe`
	if _, err := previousPinnedApp(previous, config); err == nil {
		t.Fatal("strict pin of unrelated installation was accepted")
	}
	config.StrictAdmissionUILease = false
	if actual, err := previousPinnedApp(previous, config); actual != "" || err != nil {
		t.Fatalf("unrelated optional pin should be preserved, got %q, %v", actual, err)
	}
}
