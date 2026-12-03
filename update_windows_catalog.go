package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/updater"
)

const windowsInstallerManifestName = "windows-installers-v1.json"

var errUpdateManifestMissing = errors.New("update manifest was not found")

type updateHTTPStatusError int

func (status updateHTTPStatusError) Error() string {
	return fmt.Sprintf("unexpected HTTP status %d", status)
}

type windowsInstallerManifest struct {
	SchemaVersion int                     `json:"schemaVersion"`
	Version       string                  `json:"version"`
	Channel       string                  `json:"channel"`
	Packages      []windowsInstallerAsset `json:"packages"`
}

type windowsInstallerAsset struct {
	Architecture string `json:"architecture"`
	Format       string `json:"format"`
	SoftwareID   string `json:"softwareId"`
	updateManifestAsset
}

func (provider *signedManifestProvider) fetchSignedManifest(ctx context.Context, manifestURL *url.URL) ([]byte, error) {
	payload, err := provider.fetch(ctx, manifestURL, maxUpdateManifestSize)
	if err != nil {
		var status updateHTTPStatusError
		if errors.As(err, &status) && status == http.StatusNotFound {
			return nil, errUpdateManifestMissing
		}
		return nil, fmt.Errorf("download update manifest: %w", err)
	}
	signatureURL := *manifestURL
	signatureURL.Path += ".sig"
	// ResolveReference already supplies a decoded Path. Derive its new encoded
	// value from that path so an existing RawPath cannot refer to the old asset.
	signatureURL.RawPath = ""
	rawSignature, err := provider.fetch(ctx, &signatureURL, maxUpdateSignatureSize)
	if err != nil {
		return nil, fmt.Errorf("download update manifest signature: %w", err)
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(rawSignature)))
	if err != nil || !ed25519.Verify(provider.publicKey, payload, signature) {
		return nil, errors.New("update manifest signature is invalid")
	}
	return payload, nil
}

func (provider *signedManifestProvider) checkWindowsInstaller(ctx context.Context, request updater.CheckRequest, release *updateManifest) (*updater.Release, error) {
	format := provider.windowsInstallerFormat
	if format != "exe" && format != "msi" {
		return nil, errors.New("the Windows installation channel cannot be verified")
	}
	catalogURL := provider.manifestURL.ResolveReference(&url.URL{Path: windowsInstallerManifestName})
	payload, err := provider.fetchSignedManifest(ctx, catalogURL)
	if err != nil {
		// A legacy stable release may have no catalog. Never fall back when the
		// signature is missing or invalid, or when MSI or arm64 is required.
		if errors.Is(err, errUpdateManifestMissing) && format == "exe" && request.Arch == "amd64" {
			return nil, nil
		}
		return nil, err
	}
	asset, err := provider.selectWindowsInstaller(payload, release, request.Arch, format)
	if err != nil {
		return nil, err
	}
	return &updater.Release{
		Version: release.Version, Channel: release.Channel, Name: "Soha " + release.Version,
		Notes: release.Notes, PublishedAt: release.PublishedAt,
		Artifact: updater.Artifact{
			Filename: asset.name, Filetype: "." + format, Size: asset.size,
			Platform: "windows", Arch: request.Arch,
		},
		Verification: &updater.Verification{DigestAlgo: "sha256", Digest: append([]byte(nil), asset.digest...)},
		Metadata: map[string]any{
			updateMetadataInstallMode: "external", updateMetadataDownloadMode: "full",
			updateMetadataReleaseURL: asset.url.String(), updateMetadataInstallerFormat: format,
			updateMetadataCandidate: &updateDownloadCandidate{full: asset},
		},
	}, nil
}

func (provider *signedManifestProvider) selectWindowsInstaller(payload []byte, release *updateManifest, arch, format string) (verifiedUpdateAsset, error) {
	var catalog windowsInstallerManifest
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&catalog); err != nil {
		return verifiedUpdateAsset{}, fmt.Errorf("decode Windows installer catalog: %w", err)
	}
	if err := ensureUpdateManifestEOF(decoder); err != nil {
		return verifiedUpdateAsset{}, err
	}
	if catalog.SchemaVersion != 1 || catalog.Version != release.Version || catalog.Channel != release.Channel || len(catalog.Packages) != 4 {
		return verifiedUpdateAsset{}, errors.New("the Windows installer catalog does not match the release")
	}
	packages := make(map[[2]string]verifiedUpdateAsset, len(catalog.Packages))
	for _, item := range catalog.Packages {
		key := [2]string{item.Architecture, item.Format}
		if _, exists := packages[key]; exists {
			return verifiedUpdateAsset{}, errors.New("the Windows installer catalog repeats an installer")
		}
		asset, err := provider.verifyWindowsInstallerAsset(catalog.Version, item)
		if err != nil {
			return verifiedUpdateAsset{}, err
		}
		packages[key] = asset
	}
	asset, ok := packages[[2]string{arch, format}]
	if !ok {
		return verifiedUpdateAsset{}, errors.New("the Windows installer catalog has no package for this installation channel")
	}
	return asset, nil
}

func (provider *signedManifestProvider) verifyWindowsInstallerAsset(version string, asset windowsInstallerAsset) (verifiedUpdateAsset, error) {
	if (asset.Architecture != "amd64" && asset.Architecture != "arm64") || (asset.Format != "exe" && asset.Format != "msi") {
		return verifiedUpdateAsset{}, errors.New("the Windows installer catalog has an unsupported package")
	}
	expectedName := fmt.Sprintf("soha-app-v%s-windows-%s-installer.%s", version, asset.Architecture, asset.Format)
	if asset.SoftwareID != "soha-app-windows-"+asset.Format || asset.Name != expectedName || !safeUpdateAssetName(asset.Name) ||
		asset.Size <= 0 || asset.Size > maxUpdateAssetSize {
		return verifiedUpdateAsset{}, errors.New("the Windows installer catalog has invalid asset metadata")
	}
	digest, err := decodeSHA256(asset.SHA256)
	if err != nil {
		return verifiedUpdateAsset{}, err
	}
	target, err := provider.assetURL(version, asset.Name)
	if err != nil {
		return verifiedUpdateAsset{}, err
	}
	return verifiedUpdateAsset{name: asset.Name, size: asset.Size, digest: digest, url: target}, nil
}
