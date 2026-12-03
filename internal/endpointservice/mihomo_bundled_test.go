package endpointservice

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundledMihomoKeepsSecretAndUsesCurrentPayload(t *testing.T) {
	t.Parallel()
	state := t.TempDir()
	release := func(version, digest string) string {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "mihomo"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mihomo", "mihomo.exe"), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		manifest := `{"mihomoVersion":"` + version + `","mihomoSHA256":"` + digest + `"}`
		if err := os.WriteFile(filepath.Join(dir, "network-components.json"), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	v1, v2 := release("v1", strings.Repeat("1", 64)), release("v2", strings.Repeat("2", 64))
	var originalSecret string
	for _, dir := range []string{v1, v2, v1} {
		config := Config{StateDirectory: state}
		if err := config.ConfigureBundledMihomo(dir); err != nil {
			t.Fatal(err)
		}
		if config.MihomoProcess.Binary != filepath.Join(dir, "mihomo", "mihomo.exe") || config.MihomoProcess.Ownership != "soha_owned" {
			t.Fatalf("invalid process pin: %#v", config.MihomoProcess)
		}
		secret, err := config.MihomoControllerSecret()
		if err != nil {
			t.Fatal(err)
		}
		if originalSecret == "" {
			originalSecret = secret
		}
		if secret != originalSecret {
			t.Fatal("controller credential rotated when payload changed")
		}
	}
}

func TestBundledMihomoPreservesOperatorConfiguration(t *testing.T) {
	t.Parallel()
	config := Config{
		MihomoControllerURL:        "http://127.0.0.1:12000",
		MihomoControllerSecretFile: "operator-owned",
		MihomoProcess:              MihomoProcessConfig{Ownership: "external"},
	}
	if err := config.ConfigureBundledMihomo(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !config.MihomoConfigured() || config.MihomoProcess.Ownership != "external" || config.bundledMihomoSecret {
		t.Fatalf("operator configuration changed: %#v", config.MihomoProcess)
	}
}
