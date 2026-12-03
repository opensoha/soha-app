//go:build windows

package endpointservice

import (
	"path/filepath"
	"testing"
)

func TestWindowsPackageLineageRequiresExactInstallerRoot(t *testing.T) {
	versions := `C:\Program Files\OpenSoha\Soha\versions`
	current := filepath.Join(versions, "release-123", "soha-app.exe")
	for _, tc := range []struct {
		name, previous string
		allowed        bool
	}{
		{"prior version", filepath.Join(versions, "release-100", "soha-app.exe"), true},
		{"rollback version", filepath.Join(versions, "release-200", "SOHA-App.exe"), true},
		{"private staging", filepath.Join(versions, ".staging-100", "soha-app.exe"), false},
		{"different package", `C:\Program Files\Other\versions\release-100\soha-app.exe`, false},
		{"custom install outside managed lineage", `D:\Soha\soha-app.exe`, false},
		{"substituted image", filepath.Join(versions, "release-100", "soha.exe"), false},
		{"traversal", versions + `\release-100\..\release-200\soha-app.exe`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameWindowsPackageLineage(tc.previous, current, versions); got != tc.allowed {
				t.Fatalf("sameWindowsPackageLineage(%q, %q) = %t", tc.previous, current, got)
			}
		})
	}
}

func TestWindowsRemovalPreservesOperatorSuppliedSecret(t *testing.T) {
	state := `C:\ProgramData\OpenSoha\Soha\state`
	controller := filepath.Join(state, "mihomo-controller.dpapi")
	config := Config{StateDirectory: state, MihomoControllerSecretFile: controller}
	if !windowsOperatorSuppliedFile(config, controller) {
		t.Fatal("operator's controller secret must survive cleanup")
	}
	if windowsOperatorSuppliedFile(config, config.PrivateKeyPath()) {
		t.Fatal("generated VPN identity must remain eligible for cleanup")
	}
}
