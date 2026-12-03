package endpointservice

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const bundledMihomoSecretDescription = "OpenSoha bundled mihomo controller credential"

type bundledComponents struct {
	Architecture  string `json:"architecture"`
	WintunVersion string `json:"wintunVersion"`
	WintunSHA256  string `json:"wintunSHA256"`
	MihomoVersion string `json:"mihomoVersion"`
	MihomoSHA256  string `json:"mihomoSHA256"`
}

// ConfigureBundledMihomo derives the managed process from the current installed
// payload. Explicit operator configuration takes precedence over the payload.
func (config *Config) ConfigureBundledMihomo(installDirectory string) error {
	if config.MihomoConfigured() || config.MihomoProcess.Ownership != "" {
		return nil
	}
	manifest, err := readFileBounded(filepath.Join(installDirectory, "network-components.json"), 4096, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read bundled network components: %w", err)
	}
	var components bundledComponents
	if err := decodeStrict(manifest, &components); err != nil {
		return fmt.Errorf("decode bundled network components: %w", err)
	}
	process := MihomoProcessConfig{
		Ownership: "soha_owned",
		Binary:    filepath.Join(installDirectory, "mihomo", "mihomo.exe"),
		Version:   components.MihomoVersion,
		SHA256:    components.MihomoSHA256,
	}
	if err := process.validate(true); err != nil {
		return err
	}

	secretPath := filepath.Join(config.StateDirectory, "mihomo-controller.dpapi")
	if _, err := os.Lstat(secretPath); errors.Is(err, os.ErrNotExist) {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		plain := make([]byte, hex.EncodedLen(len(random)))
		hex.Encode(plain, random[:])
		clear(random[:])
		if err := saveProtectedState(secretPath, plain, bundledMihomoSecretDescription); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	config.MihomoProcess = process
	config.MihomoControllerURL = "http://127.0.0.1:19097"
	config.MihomoControllerSecretFile = secretPath
	config.bundledMihomoSecret = true
	return nil
}
