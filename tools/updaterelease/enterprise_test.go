package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type enterpriseFixture struct {
	directory   string
	version     string
	channel     string
	publishedAt time.Time
	publicKey   ed25519.PublicKey
	privateKey  ed25519.PrivateKey
}

func TestEnterpriseBuildAndVerifyCoverage(t *testing.T) {
	fixture := newEnterpriseFixture(t, "0.2.0", "stable")
	privateKeyPath := filepath.Join(t.TempDir(), "update-private.key")
	publicKeyPath := filepath.Join(t.TempDir(), "update-public.key")
	notesPath := filepath.Join(t.TempDir(), "notes.md")
	if err := os.WriteFile(privateKeyPath, fixture.privateKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicKeyPath, fixture.publicKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(notesPath, []byte("Enterprise release"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBuild([]string{
		"--dir", fixture.directory,
		"--version", fixture.version,
		"--channel", fixture.channel,
		"--notes-file", notesPath,
		"--published-at", fixture.publishedAt.Format(time.RFC3339),
		"--private-key", privateKeyPath,
		"--windows-enterprise",
	}); err != nil {
		t.Fatal(err)
	}
	if err := runVerify([]string{
		"--dir", fixture.directory,
		"--public-key", publicKeyPath,
		"--windows-enterprise",
	}); err != nil {
		t.Fatal(err)
	}

	payload := readFile(t, filepath.Join(fixture.directory, windowsInstallersName))
	if err := verifyManifestSignature(payload, filepath.Join(fixture.directory, windowsInstallersSignature), fixture.publicKey); err != nil {
		t.Fatal(err)
	}
	installers, err := decodeWindowsInstallers(payload)
	if err != nil {
		t.Fatal(err)
	}
	if installers.SchemaVersion != 1 || installers.Version != fixture.version || installers.Channel != fixture.channel {
		t.Fatalf("unexpected Windows installer manifest identity: %#v", installers)
	}
	expected := windowsEnterprisePackages()
	if len(installers.Packages) != len(expected) {
		t.Fatalf("got %d Windows installer packages, want %d", len(installers.Packages), len(expected))
	}
	for index, spec := range expected {
		entry := installers.Packages[index]
		name := windowsInstallerName(fixture.version, spec.architecture, spec.format)
		if entry.Architecture != spec.architecture || entry.Format != spec.format || entry.SoftwareID != spec.softwareID || entry.Name != name {
			t.Fatalf("unexpected Windows installer package %d: %#v", index, entry)
		}
		asset, err := artifactForFile(filepath.Join(fixture.directory, name))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Size != asset.Size || entry.SHA256 != asset.SHA256 {
			t.Fatalf("Windows installer package %s does not match its asset", name)
		}
	}

	checksums := readChecksumNames(t, fixture.directory)
	for _, spec := range expected {
		name := windowsInstallerName(fixture.version, spec.architecture, spec.format)
		if !checksums[name] {
			t.Errorf("checksums.txt is missing Windows installer %s", name)
		}
	}
	for _, name := range windowsEnterpriseDiagnostics(fixture.version) {
		if !checksums[name] {
			t.Errorf("checksums.txt is missing Windows diagnostic %s", name)
		}
	}

	manifestPayload := readFile(t, filepath.Join(fixture.directory, manifestName))
	release, err := decodeManifest(manifestPayload)
	if err != nil {
		t.Fatal(err)
	}
	if len(release.Targets) != 3 {
		t.Fatalf("v1 manifest target set changed: %#v", release.Targets)
	}
	if name := release.Targets["windows-amd64"].Full.Name; name != fmt.Sprintf("soha-app-v%s-windows-amd64.exe", fixture.version) {
		t.Fatalf("v1 manifest Windows target = %s", name)
	}
	if err := verifyRelease(fixture.directory, fixture.publicKey, ""); err == nil || !strings.Contains(err.Error(), "unexpected release asset") {
		t.Fatalf("legacy verification accepted an enterprise bundle: %v", err)
	}
}

func TestEnterpriseFlagAbsentKeepsLegacyRelease(t *testing.T) {
	directory := t.TempDir()
	writeLegacyReleaseAssets(t, directory, "0.2.0")
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	publishedAt := time.Date(2026, time.September, 1, 12, 0, 0, 0, time.UTC)
	if err := buildRelease(directory, "0.2.0", "stable", "Legacy", publishedAt, privateKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelease(directory, publicKey, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, windowsInstallersName)); !os.IsNotExist(err) {
		t.Fatalf("legacy build created a Windows installer manifest: %v", err)
	}
	release, err := decodeManifest(readFile(t, filepath.Join(directory, manifestName)))
	if err != nil {
		t.Fatal(err)
	}
	if len(release.Targets) != 3 || release.SchemaVersion != 1 {
		t.Fatalf("legacy v1 manifest changed: %#v", release)
	}
	if release.Targets["windows-amd64"].Full.Name != "soha-app-v0.2.0-windows-amd64.exe" {
		t.Fatalf("legacy Windows target changed: %#v", release.Targets["windows-amd64"])
	}
}

func TestEnterpriseManifestRejectsDamageAndInvalidCoverage(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, fixture enterpriseFixture)
		want   string
	}{
		{
			name: "installer digest",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				appendFile(t, filepath.Join(fixture.directory, "soha-app-v0.2.0-windows-amd64-installer.msi"))
			},
			want: "checksum mismatch",
		},
		{
			name: "secondary signature",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				_, otherKey, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				payload := readFile(t, filepath.Join(fixture.directory, windowsInstallersName))
				signature := base64.StdEncoding.EncodeToString(ed25519.Sign(otherKey, payload)) + "\n"
				writeFile(t, filepath.Join(fixture.directory, windowsInstallersSignature), []byte(signature))
				if err := writeChecksums(fixture.directory); err != nil {
					t.Fatal(err)
				}
			},
			want: "signature is invalid",
		},
		{
			name: "identity version",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				rewriteWindowsInstallers(t, fixture, func(release *windowsInstallers) {
					release.Version = "0.2.1"
				})
			},
			want: "does not match",
		},
		{
			name: "identity channel",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				rewriteWindowsInstallers(t, fixture, func(release *windowsInstallers) {
					release.Channel = "test"
				})
			},
			want: "does not match",
		},
		{
			name: "duplicate package",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				rewriteWindowsInstallers(t, fixture, func(release *windowsInstallers) {
					release.Packages[1] = release.Packages[0]
				})
			},
			want: "duplicate",
		},
		{
			name: "missing package",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				rewriteWindowsInstallers(t, fixture, func(release *windowsInstallers) {
					release.Packages = release.Packages[:3]
				})
			},
			want: "exactly four",
		},
		{
			name: "wrong extension",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				rewriteWindowsInstallers(t, fixture, func(release *windowsInstallers) {
					release.Packages[1].Name = strings.TrimSuffix(release.Packages[1].Name, ".msi") + ".exe"
				})
			},
			want: "name or extension",
		},
		{
			name: "wrong software id",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				rewriteWindowsInstallers(t, fixture, func(release *windowsInstallers) {
					release.Packages[1].SoftwareID = "soha-app-windows-exe"
				})
			},
			want: "softwareId",
		},
		{
			name: "unknown json field",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				payload := readFile(t, filepath.Join(fixture.directory, windowsInstallersName))
				payload = bytes.Replace(payload, []byte("\"packages\":"), []byte("\"publishedAt\":\"2026-09-01T12:00:00Z\",\n  \"packages\":"), 1)
				signWindowsInstallers(t, fixture, payload)
			},
			want: "unknown field",
		},
		{
			name: "duplicate json key",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				payload := readFile(t, filepath.Join(fixture.directory, windowsInstallersName))
				needle := []byte("\"schemaVersion\": 1")
				replacement := []byte("\"schemaVersion\": 1,\n  \"schemaVersion\": 1")
				payload = bytes.Replace(payload, needle, replacement, 1)
				signWindowsInstallers(t, fixture, payload)
			},
			want: "duplicate JSON key",
		},
		{
			name: "unknown file",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				writeFile(t, filepath.Join(fixture.directory, "soha-app-v0.2.0-windows-amd64-extra.exe"), []byte("extra"))
				if err := writeChecksums(fixture.directory); err != nil {
					t.Fatal(err)
				}
			},
			want: "unexpected release asset",
		},
		{
			name: "diagnostic digest",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				appendFile(t, filepath.Join(fixture.directory, "soha-app-service-v0.2.0-windows-arm64.exe"))
			},
			want: "checksum mismatch",
		},
		{
			name: "missing diagnostic",
			mutate: func(t *testing.T, fixture enterpriseFixture) {
				if err := os.Remove(filepath.Join(fixture.directory, "soha-app-v0.2.0-windows-arm64.exe")); err != nil {
					t.Fatal(err)
				}
				if err := writeChecksums(fixture.directory); err != nil {
					t.Fatal(err)
				}
			},
			want: "soha-app-v0.2.0-windows-arm64.exe",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newEnterpriseFixture(t, "0.2.0", "stable")
			if err := buildReleaseWithOptions(fixture.directory, fixture.version, fixture.channel, "Enterprise", fixture.publishedAt, fixture.privateKey, nil, releaseOptions{windowsEnterprise: true}); err != nil {
				t.Fatal(err)
			}
			if err := verifyReleaseWithOptions(fixture.directory, fixture.publicKey, "", releaseOptions{windowsEnterprise: true}); err != nil {
				t.Fatal(err)
			}
			testCase.mutate(t, fixture)
			err := verifyReleaseWithOptions(fixture.directory, fixture.publicKey, "", releaseOptions{windowsEnterprise: true})
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("verify error = %v, want %q", err, testCase.want)
			}
		})
	}
}

func TestEnterpriseManifestSigningOrderIsDeterministic(t *testing.T) {
	first := newEnterpriseFixture(t, "0.2.0", "stable")
	second := newEnterpriseFixture(t, "0.2.0", "stable")
	second.privateKey = first.privateKey
	second.publicKey = first.publicKey
	for _, fixture := range []enterpriseFixture{first, second} {
		if err := buildReleaseWithOptions(fixture.directory, fixture.version, fixture.channel, "Enterprise", fixture.publishedAt, fixture.privateKey, nil, releaseOptions{windowsEnterprise: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{manifestName, signatureName, windowsInstallersName, windowsInstallersSignature} {
		firstPayload := readFile(t, filepath.Join(first.directory, name))
		secondPayload := readFile(t, filepath.Join(second.directory, name))
		if !bytes.Equal(firstPayload, secondPayload) {
			t.Fatalf("%s differs between deterministic builds", name)
		}
	}
}

func newEnterpriseFixture(t *testing.T, version, channel string) enterpriseFixture {
	t.Helper()
	directory := t.TempDir()
	writeLegacyReleaseAssets(t, directory, version)
	writeEnterpriseReleaseAssets(t, directory, version)
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return enterpriseFixture{
		directory:   directory,
		version:     version,
		channel:     channel,
		publishedAt: time.Date(2026, time.September, 1, 12, 0, 0, 0, time.UTC),
		publicKey:   publicKey,
		privateKey:  privateKey,
	}
}

func writeLegacyReleaseAssets(t *testing.T, directory, version string) {
	t.Helper()
	for _, name := range []string{
		fmt.Sprintf("soha-app-v%s-windows-amd64.exe", version),
		fmt.Sprintf("soha-app-v%s-windows-amd64-installer.exe", version),
		fmt.Sprintf("soha-app-service-v%s-windows-amd64.exe", version),
		fmt.Sprintf("soha-app-v%s-linux-amd64.deb", version),
		fmt.Sprintf("soha-app-network-service-v%s-linux-amd64.tar.gz", version),
		fmt.Sprintf("soha-app-v%s-darwin-arm64.dmg", version),
	} {
		writeTestArtifact(t, directory, name, []byte(name))
	}
	writeTestAppZIP(t, filepath.Join(directory, fmt.Sprintf("soha-app-v%s-darwin-arm64.zip", version)))
}

func writeEnterpriseReleaseAssets(t *testing.T, directory, version string) {
	t.Helper()
	for _, name := range []string{
		fmt.Sprintf("soha-app-v%s-windows-amd64-installer.msi", version),
		fmt.Sprintf("soha-app-v%s-windows-arm64-installer.exe", version),
		fmt.Sprintf("soha-app-v%s-windows-arm64-installer.msi", version),
		fmt.Sprintf("soha-app-v%s-windows-arm64.exe", version),
		fmt.Sprintf("soha-app-service-v%s-windows-arm64.exe", version),
	} {
		writeTestArtifact(t, directory, name, []byte(name))
	}
}

func rewriteWindowsInstallers(t *testing.T, fixture enterpriseFixture, mutate func(*windowsInstallers)) {
	t.Helper()
	payload := readFile(t, filepath.Join(fixture.directory, windowsInstallersName))
	release, err := decodeWindowsInstallers(payload)
	if err != nil {
		t.Fatal(err)
	}
	mutate(&release)
	payload, err = marshalWindowsInstallers(release)
	if err != nil {
		t.Fatal(err)
	}
	signWindowsInstallers(t, fixture, payload)
}

func signWindowsInstallers(t *testing.T, fixture enterpriseFixture, payload []byte) {
	t.Helper()
	writeFile(t, filepath.Join(fixture.directory, windowsInstallersName), payload)
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.privateKey, payload)) + "\n"
	writeFile(t, filepath.Join(fixture.directory, windowsInstallersSignature), []byte(signature))
	if err := writeChecksums(fixture.directory); err != nil {
		t.Fatal(err)
	}
}

func readChecksumNames(t *testing.T, directory string) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(readFile(t, filepath.Join(directory, checksumsName)))), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) == 2 {
			names[parts[1]] = true
		}
	}
	return names
}

func readFile(t *testing.T, filePath string) []byte {
	t.Helper()
	payload, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func writeFile(t *testing.T, filePath string, payload []byte) {
	t.Helper()
	if err := os.WriteFile(filePath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendFile(t *testing.T, filePath string) {
	t.Helper()
	file, err := os.OpenFile(filePath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("tampered")); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
