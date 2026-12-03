//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/opensoha/soha-app/internal/endpointservice"
	"golang.org/x/sys/windows"
)

var (
	windowsUpdateReleaseDirectory = regexp.MustCompile(`^release-[0-9]+$`)
	windowsMSIProductCode         = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
)

func installedWindowsUpdateFormat(executable string) string {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return ""
	}
	root := filepath.Join(programFiles, "OpenSoha", "Soha")
	versionDir := filepath.Dir(executable)
	if !strings.EqualFold(filepath.Dir(versionDir), filepath.Join(root, "versions")) ||
		!windowsUpdateReleaseDirectory.MatchString(filepath.Base(versionDir)) ||
		!strings.EqualFold(filepath.Base(executable), "soha-app.exe") {
		return ""
	}
	if endpointservice.VerifyWindowsProtectedInstallPath(executable) != nil {
		return "invalid"
	}
	marker := filepath.Join(root, "msi-active.json")
	if _, err := os.Lstat(marker); errors.Is(err, os.ErrNotExist) {
		return "exe"
	} else if err != nil || endpointservice.VerifyWindowsProtectedInstallPath(marker) != nil {
		return "invalid"
	}
	data, err := readFileLimited(marker, 4096)
	if err != nil {
		return "invalid"
	}
	var owner struct {
		ProductCode string
		Candidate   string
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&owner) != nil || ensureUpdateManifestEOF(decoder) != nil ||
		!windowsMSIProductCode.MatchString(owner.ProductCode) || owner.Candidate != filepath.Base(versionDir) {
		return "invalid"
	}
	return "msi"
}
