package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/updater"
)

func TestWindowsInstallerCatalogMatchesChannelAndArchitecture(t *testing.T) {
	for _, test := range []struct {
		name   string
		arch   string
		format string
		alter  string
		want   string
	}{
		{name: "MSI on ARM64", arch: "arm64", format: "msi", want: "soha-app-v0.2.1-test.2-windows-arm64-installer.msi"},
		{name: "NSIS on x64", arch: "amd64", format: "exe", want: "soha-app-v0.2.1-test.2-windows-amd64-installer.exe"},
		{name: "NSIS legacy v1 fallback", arch: "amd64", format: "exe", alter: "missing", want: "soha-app-v0.2.1-test.2-windows-amd64.exe"},
		{name: "MSI does not fall back to EXE", arch: "amd64", format: "msi", alter: "missing"},
		{name: "unsigned catalog is rejected", arch: "amd64", format: "exe", alter: "missing-signature"},
		{name: "changed catalog is rejected", arch: "amd64", format: "exe", alter: "tamper"},
		{name: "catalog version mismatch", arch: "amd64", format: "exe", alter: "wrong-version"},
		{name: "wrong software ID", arch: "amd64", format: "exe", alter: "wrong-software-id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			feed, key := newWindowsInstallerTestFeed(t, test.alter)
			server := httptest.NewServer(http.HandlerFunc(feed.serveHTTP))
			defer server.Close()
			provider, err := newSignedManifestProvider(signedManifestProviderConfig{
				Mode: updateModeTest, ManifestURL: server.URL + "/update-manifest-v1.json",
				PublicKey: key, HTTPClient: server.Client(), WindowsInstallerFormat: test.format,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := provider.Check(t.Context(), updater.CheckRequest{
				CurrentVersion: "0.2.0-test.1", Platform: "windows", Arch: test.arch,
			})
			if test.want == "" {
				if err == nil || got != nil {
					t.Fatalf("unexpected successful update: %+v, %v", got, err)
				}
				return
			}
			if err != nil || got == nil || got.Artifact.Filename != test.want || got.Metadata[updateMetadataInstallMode] != "external" {
				t.Fatalf("got %+v, %v, want external %s", got, err, test.want)
			}
			if test.alter == "" && (got.Metadata[updateMetadataInstallerFormat] != test.format ||
				got.Metadata[updateMetadataReleaseURL] != server.URL+"/"+test.want) {
				t.Fatalf("wrong installer link or format: %+v", got.Metadata)
			}
		})
	}
}

func newWindowsInstallerTestFeed(t *testing.T, alter string) (*updateTestFeed, ed25519.PublicKey) {
	t.Helper()
	const version = "0.2.1-test.2"
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	feed := &updateTestFeed{assets: map[string][]byte{}}
	legacy := updateManifest{SchemaVersion: 1, Version: version, Channel: "test", PublishedAt: time.Now(),
		Targets: map[string]updateManifestTarget{"windows-amd64": {InstallMode: "external", Full: updateManifestAsset{
			Name: "soha-app-v" + version + "-windows-amd64.exe", Size: 3, SHA256: testSHA256([]byte("exe")),
		}}},
	}
	marshal := func(data any) []byte {
		payload, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	sign := func(payload []byte) []byte {
		return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	}
	feed.manifest = marshal(legacy)
	feed.signature = sign(feed.manifest)
	if alter == "missing" {
		return feed, publicKey
	}
	catalog := windowsInstallerManifest{SchemaVersion: 1, Version: version, Channel: "test"}
	for _, arch := range []string{"amd64", "arm64"} {
		for _, format := range []string{"exe", "msi"} {
			catalog.Packages = append(catalog.Packages, windowsInstallerAsset{
				Architecture: arch, Format: format, SoftwareID: "soha-app-windows-" + format,
				updateManifestAsset: updateManifestAsset{
					Name: fmt.Sprintf("soha-app-v%s-windows-%s-installer.%s", version, arch, format),
					Size: 3, SHA256: testSHA256([]byte(format)),
				},
			})
		}
	}
	switch alter {
	case "wrong-version":
		catalog.Version = "0.2.2-test.2"
	case "wrong-software-id":
		catalog.Packages[0].SoftwareID = "soha-app-windows-msi"
	}
	payload := marshal(catalog)
	if alter != "missing-signature" {
		feed.assets[windowsInstallerManifestName+".sig"] = sign(payload)
	}
	if alter == "tamper" {
		payload = append(payload, ' ')
	}
	feed.assets[windowsInstallerManifestName] = payload
	return feed, publicKey
}
