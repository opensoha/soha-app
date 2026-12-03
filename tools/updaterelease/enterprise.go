package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	windowsInstallersName      = "windows-installers-v1.json"
	windowsInstallersSignature = windowsInstallersName + ".sig"
)

type releaseOptions struct {
	windowsEnterprise bool
}

type windowsInstallers struct {
	SchemaVersion int                     `json:"schemaVersion"`
	Version       string                  `json:"version"`
	Channel       string                  `json:"channel"`
	Packages      []windowsInstallerEntry `json:"packages"`
}

type windowsInstallerEntry struct {
	Architecture string `json:"architecture"`
	Format       string `json:"format"`
	SoftwareID   string `json:"softwareId"`
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
}

type windowsInstallerSpec struct {
	architecture string
	format       string
	softwareID   string
}

func buildWindowsEnterpriseBundle(directory, version, channel string, privateKey ed25519.PrivateKey) error {
	release := windowsInstallers{
		SchemaVersion: 1,
		Version:       version,
		Channel:       channel,
		Packages:      make([]windowsInstallerEntry, 0, 4),
	}
	for _, spec := range windowsEnterprisePackages() {
		name := windowsInstallerName(version, spec.architecture, spec.format)
		asset, err := artifactForFile(filepath.Join(directory, name))
		if err != nil {
			return fmt.Errorf("inspect %s: %w", name, err)
		}
		release.Packages = append(release.Packages, windowsInstallerEntry{
			Architecture: spec.architecture,
			Format:       spec.format,
			SoftwareID:   spec.softwareID,
			Name:         asset.Name,
			Size:         asset.Size,
			SHA256:       asset.SHA256,
		})
	}
	for _, name := range windowsEnterpriseDiagnostics(version) {
		if _, err := artifactForFile(filepath.Join(directory, name)); err != nil {
			return fmt.Errorf("inspect %s: %w", name, err)
		}
	}
	payload, err := marshalWindowsInstallers(release)
	if err != nil {
		return err
	}
	if len(payload) > maxManifestSize {
		return errors.New("the Windows installer manifest exceeds 1 MiB")
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, payload)) + "\n"
	if err := os.WriteFile(filepath.Join(directory, windowsInstallersName), payload, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, windowsInstallersSignature), []byte(signature), 0o644)
}

func verifyWindowsEnterpriseBundle(directory, version, channel string, publicKey ed25519.PublicKey) (map[string]bool, error) {
	payload, err := readLimited(filepath.Join(directory, windowsInstallersName), maxManifestSize)
	if err != nil {
		return nil, err
	}
	if err := rejectDuplicateJSONKeys(payload); err != nil {
		return nil, fmt.Errorf("decode Windows installer manifest: %w", err)
	}
	if err := verifyManifestSignature(payload, filepath.Join(directory, windowsInstallersSignature), publicKey); err != nil {
		return nil, fmt.Errorf("verify Windows installer manifest: %w", err)
	}
	release, err := decodeWindowsInstallers(payload)
	if err != nil {
		return nil, err
	}
	if err := validateWindowsInstallers(release, version, channel); err != nil {
		return nil, err
	}
	allowed := map[string]bool{
		windowsInstallersName:      true,
		windowsInstallersSignature: true,
	}
	for _, entry := range release.Packages {
		if err := verifyArtifact(directory, artifact{Name: entry.Name, Size: entry.Size, SHA256: entry.SHA256}); err != nil {
			return nil, fmt.Errorf("verify Windows installer %s: %w", entry.Name, err)
		}
		allowed[entry.Name] = true
	}
	for _, name := range windowsEnterpriseDiagnostics(version) {
		if _, err := artifactForFile(filepath.Join(directory, name)); err != nil {
			return nil, fmt.Errorf("verify %s: %w", name, err)
		}
		allowed[name] = true
	}
	return allowed, nil
}

func windowsEnterprisePackages() []windowsInstallerSpec {
	return []windowsInstallerSpec{
		{architecture: "amd64", format: "exe", softwareID: "soha-app-windows-exe"},
		{architecture: "amd64", format: "msi", softwareID: "soha-app-windows-msi"},
		{architecture: "arm64", format: "exe", softwareID: "soha-app-windows-exe"},
		{architecture: "arm64", format: "msi", softwareID: "soha-app-windows-msi"},
	}
}

func windowsEnterpriseDiagnostics(version string) []string {
	return []string{
		fmt.Sprintf("soha-app-v%s-windows-arm64.exe", version),
		fmt.Sprintf("soha-app-service-v%s-windows-arm64.exe", version),
	}
}

func windowsInstallerName(version, architecture, format string) string {
	return fmt.Sprintf("soha-app-v%s-windows-%s-installer.%s", version, architecture, format)
}

func validateWindowsInstallers(release windowsInstallers, version, channel string) error {
	if release.SchemaVersion != 1 {
		return errors.New("the Windows installer manifest schemaVersion is invalid")
	}
	if release.Version != version || release.Channel != channel {
		return errors.New("the Windows installer manifest version or channel does not match the release manifest")
	}
	if err := validateVersionChannel(release.Version, release.Channel); err != nil {
		return err
	}
	if len(release.Packages) != len(windowsEnterprisePackages()) {
		return errors.New("the Windows installer manifest must contain exactly four packages")
	}
	seen := make(map[string]bool, len(release.Packages))
	for _, entry := range release.Packages {
		spec, ok := windowsInstallerSpecFor(entry.Architecture, entry.Format)
		if !ok {
			return errors.New("the Windows installer package architecture or format is invalid")
		}
		key := entry.Architecture + "/" + entry.Format
		if seen[key] {
			return errors.New("the Windows installer manifest contains a duplicate package")
		}
		seen[key] = true
		if entry.SoftwareID != spec.softwareID {
			return errors.New("the Windows installer package softwareId is invalid")
		}
		if entry.Name != windowsInstallerName(version, entry.Architecture, entry.Format) {
			return errors.New("the Windows installer package name or extension is invalid")
		}
		if entry.Size <= 0 || entry.Size > maxArtifactSize || !validSHA256(entry.SHA256) {
			return errors.New("the Windows installer package metadata is invalid")
		}
	}
	for _, spec := range windowsEnterprisePackages() {
		if !seen[spec.architecture+"/"+spec.format] {
			return errors.New("the Windows installer manifest is missing a package")
		}
	}
	return nil
}

func windowsInstallerSpecFor(architecture, format string) (windowsInstallerSpec, bool) {
	for _, spec := range windowsEnterprisePackages() {
		if spec.architecture == architecture && spec.format == format {
			return spec, true
		}
	}
	return windowsInstallerSpec{}, false
}

func marshalWindowsInstallers(release windowsInstallers) ([]byte, error) {
	payload, err := json.MarshalIndent(release, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

func decodeWindowsInstallers(payload []byte) (windowsInstallers, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var release windowsInstallers
	if err := decoder.Decode(&release); err != nil {
		return windowsInstallers{}, fmt.Errorf("decode Windows installer manifest: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return windowsInstallers{}, errors.New("the Windows installer manifest contains trailing data")
	}
	return release, nil
}

func rejectDuplicateJSONKeys(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("JSON contains trailing data")
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = true
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return errors.New("JSON delimiter is invalid")
	}
}
