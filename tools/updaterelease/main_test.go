package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRepositoryVersionMetadata(t *testing.T) {
	if err := checkVersionFiles(filepath.Join("..", ".."), "0.2.0"); err != nil {
		t.Fatal(err)
	}
}

func TestRepositoryVersionMetadataAcceptsCRLF(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"build/config.yml", "build/linux/nfpm/nfpm.yaml",
		"build/windows/wails.exe.manifest", "build/windows/nsis/wails_tools.nsh",
		"build/darwin/Info.plist", "build/windows/info.json",
		"frontend/package.json", "frontend/package-lock.json",
	} {
		payload, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		destination := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			t.Fatal(err)
		}
		payload = bytes.ReplaceAll(bytes.ReplaceAll(payload, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
		if err := os.WriteFile(destination, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkVersionFiles(root, "0.2.0"); err != nil {
		t.Fatal(err)
	}
	if err := checkVersionFiles(root, "0.2.1"); err == nil {
		t.Fatal("accepted mismatched version metadata")
	}
}

func TestBuildAndVerifyRelease(t *testing.T) {
	directory := t.TempDir()
	writeTestArtifact(t, directory, "soha-app-v0.2.0-windows-amd64.exe", bytes.Repeat([]byte("new executable"), 512))
	writeTestArtifact(t, directory, "soha-app-v0.2.0-windows-amd64-installer.exe", []byte("installer"))
	writeTestArtifact(t, directory, "soha-app-service-v0.2.0-windows-amd64.exe", []byte("service"))
	writeTestArtifact(t, directory, "soha-app-v0.2.0-linux-amd64.deb", []byte("deb"))
	writeTestArtifact(t, directory, "soha-app-network-service-v0.2.0-linux-amd64.tar.gz", []byte("companion"))
	writeTestArtifact(t, directory, "soha-app-v0.2.0-darwin-arm64.dmg", []byte("dmg"))
	writeTestAppZIP(t, filepath.Join(directory, "soha-app-v0.2.0-darwin-arm64.zip"))

	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	publishedAt := time.Date(2026, time.September, 1, 12, 0, 0, 0, time.UTC)
	if err := buildRelease(directory, "0.2.0", "stable", "Release notes", publishedAt, privateKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelease(directory, publicKey, ""); err != nil {
		t.Fatal(err)
	}

	manifestBytes, err := os.ReadFile(filepath.Join(directory, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := decodeManifest(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Targets["windows-amd64"].InstallMode != "external" || manifest.Targets["linux-amd64"].InstallMode != "external" {
		t.Fatalf("unexpected install modes: %#v", manifest.Targets)
	}
	signatureText, err := os.ReadFile(filepath.Join(directory, signatureName))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(signatureText)))
	if err != nil || !ed25519.Verify(publicKey, manifestBytes, signature) {
		t.Fatal("manifest signature does not verify exact bytes")
	}

	if err := os.WriteFile(filepath.Join(directory, manifest.Targets["linux-amd64"].Full.Name), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelease(directory, publicKey, ""); err == nil {
		t.Fatal("verifyRelease accepted a tampered asset")
	}
}

func TestBuildReleaseKeepsMachineInstalledWindowsExternal(t *testing.T) {
	previousDirectory := t.TempDir()
	previousEXE := filepath.Join(previousDirectory, "soha-app-v0.2.0-test.1-windows-amd64.exe")
	oldBinary := bytes.Repeat([]byte("signed executable baseline\n"), 4096)
	writeTestArtifact(t, previousDirectory, filepath.Base(previousEXE), oldBinary)

	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	previousArtifact, err := artifactForFile(previousEXE)
	if err != nil {
		t.Fatal(err)
	}
	previousManifest := manifest{
		SchemaVersion: 1,
		Channel:       "test",
		Version:       "0.2.0-test.1",
		PublishedAt:   time.Date(2026, time.September, 1, 10, 0, 0, 0, time.UTC),
		Notes:         "Previous",
		Targets: map[string]target{
			"windows-amd64": {InstallMode: "self", Full: previousArtifact},
		},
	}
	previousBytes, err := marshalManifest(previousManifest)
	if err != nil {
		t.Fatal(err)
	}
	previousManifestPath := filepath.Join(previousDirectory, manifestName)
	previousSignaturePath := filepath.Join(previousDirectory, signatureName)
	writeTestArtifact(t, previousDirectory, manifestName, previousBytes)
	writeTestArtifact(t, previousDirectory, signatureName, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, previousBytes))))

	directory := t.TempDir()
	newBinary := append([]byte(nil), oldBinary...)
	copy(newBinary[len(newBinary)/2:], []byte("signed executable target"))
	currentEXE := filepath.Join(directory, "soha-app-v0.2.0-test.2-windows-amd64.exe")
	writeTestArtifact(t, directory, filepath.Base(currentEXE), newBinary)
	writeTestArtifact(t, directory, "soha-app-v0.2.0-test.2-windows-amd64-installer.exe", []byte("installer"))
	writeTestArtifact(t, directory, "soha-app-service-v0.2.0-test.2-windows-amd64.exe", []byte("service"))
	writeTestArtifact(t, directory, "soha-app-v0.2.0-test.2-linux-amd64.deb", []byte("deb"))
	writeTestArtifact(t, directory, "soha-app-network-service-v0.2.0-test.2-linux-amd64.tar.gz", []byte("companion"))
	writeTestArtifact(t, directory, "soha-app-v0.2.0-test.2-darwin-arm64.dmg", []byte("dmg"))
	writeTestAppZIP(t, filepath.Join(directory, "soha-app-v0.2.0-test.2-darwin-arm64.zip"))

	previous := &previousRelease{
		ManifestPath:   previousManifestPath,
		SignaturePath:  previousSignaturePath,
		ExecutablePath: previousEXE,
		PublicKey:      publicKey,
	}
	if err := buildRelease(directory, "0.2.0-test.2", "test", "Target", time.Now().UTC(), privateKey, previous); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelease(directory, publicKey, previousEXE); err != nil {
		t.Fatal(err)
	}

	manifestBytes, err := os.ReadFile(filepath.Join(directory, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	built, err := decodeManifest(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	if built.Targets["windows-amd64"].InstallMode != "external" || len(built.Targets["windows-amd64"].Deltas) != 0 {
		t.Fatalf("machine-installed Windows target must use the installer: %#v", built.Targets["windows-amd64"])
	}
}

func writeTestArtifact(t *testing.T, directory, name string, payload []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), payload, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeTestAppZIP(t *testing.T, destination string) {
	t.Helper()
	file, err := os.Create(destination)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	for _, item := range []struct{ name, payload string }{
		{"soha-app.app/Contents/Info.plist", "plist"},
		{"soha-app.app/Contents/MacOS/soha-app", "binary"},
		{"soha-app.app/Contents/Resources/icon.icns", "icon"},
	} {
		entry, createErr := archive.Create(item.name)
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, writeErr := entry.Write([]byte(item.payload)); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsSignatureDownloadIncludesEveryWindowsAsset(t *testing.T) {
	payload, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	payload = bytes.ReplaceAll(payload, []byte("\r\n"), []byte("\n"))
	_, job, ok := strings.Cut(string(payload), "  verify-windows-signatures:")
	if !ok {
		t.Fatal("missing Windows signature verification job")
	}
	job, _, _ = strings.Cut(job, "  verify-macos-signatures:")
	templates := regexp.MustCompile(`(?m)^\s+"(soha-app[^"]+-windows-\$arch[^"]*\.(?:exe|msi))"$`).FindAllStringSubmatch(job, -1)
	if len(templates) != 4 || !strings.Contains(job, "@('amd64', 'arm64')") ||
		!strings.Contains(job, "foreach ($name in $names) { '--pattern'; $name }") {
		t.Fatalf("signature verification does not explicitly request four assets per architecture")
	}
	for _, wantTemplate := range []string{
		"soha-app-v${env:VERSION}-windows-$arch.exe",
		"soha-app-service-v${env:VERSION}-windows-$arch.exe",
		"soha-app-v${env:VERSION}-windows-$arch-installer.exe",
		"soha-app-v${env:VERSION}-windows-$arch-installer.msi",
	} {
		found := false
		for _, match := range templates {
			found = found || match[1] == wantTemplate
		}
		if !found {
			t.Errorf("signature verification is missing %s", wantTemplate)
		}
	}
}

func TestLinuxCompanionReleaseAssetIsRequiredAndVersionExact(t *testing.T) {
	for _, mode := range []string{"present", "missing", "wrong-version", "unexpected"} {
		t.Run(mode, func(t *testing.T) {
			directory := t.TempDir()
			for _, name := range []string{"soha-app-v0.2.0-windows-amd64.exe", "soha-app-v0.2.0-windows-amd64-installer.exe", "soha-app-service-v0.2.0-windows-amd64.exe", "soha-app-v0.2.0-linux-amd64.deb", "soha-app-v0.2.0-darwin-arm64.dmg"} {
				writeTestArtifact(t, directory, name, []byte(name))
			}
			writeTestAppZIP(t, filepath.Join(directory, "soha-app-v0.2.0-darwin-arm64.zip"))
			if mode != "missing" {
				name := "soha-app-network-service-v0.2.0-linux-amd64.tar.gz"
				if mode == "wrong-version" {
					name = "soha-app-network-service-v0.2.1-linux-amd64.tar.gz"
				}
				writeTestArtifact(t, directory, name, []byte("companion"))
			}
			if mode == "unexpected" {
				writeTestArtifact(t, directory, "unexpected.tar.gz", []byte("unowned"))
			}
			publicKey, privateKey, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			buildErr := buildRelease(directory, "0.2.0", "stable", "notes", time.Now().UTC(), privateKey, nil)
			verifyErr := verifyRelease(directory, publicKey, "")
			for operation, result := range map[string]error{"build": buildErr, "verify": verifyErr} {
				if mode == "present" {
					if result != nil {
						t.Fatalf("%s: %v", operation, result)
					}
					continue
				}
				expected := "soha-app-network-service-v0.2.0-linux-amd64.tar.gz"
				if mode == "unexpected" {
					expected = "unexpected.tar.gz"
				}
				if result == nil || !strings.Contains(result.Error(), expected) {
					t.Fatalf("%s did not reject the expected asset: %v", operation, result)
				}
			}
		})
	}
}
