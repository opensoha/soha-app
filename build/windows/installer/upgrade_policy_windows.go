//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	maxUIConfigSize = 64 << 10
	beforeUIConfig  = "service-config-before.json"
	afterUIConfig   = "service-config-after.json"
)

type uiConfigChange struct {
	Before string
	After  string
}

func legacyRegistryMatches(app, uninstaller string, read func(string) string) bool {
	// Match the old NSIS layout exactly, including the commands and their
	// quoting. No uninstall command is executed during the upgrade.
	command := `"` + uninstaller + `"`
	return read("Publisher") == "OpenSoha" && read("DisplayName") == "Soha" &&
		strings.EqualFold(read("DisplayIcon"), app) && strings.EqualFold(read("UninstallString"), command) &&
		strings.EqualFold(read("QuietUninstallString"), command+" /S")
}

func replaceConfigPin(raw []byte, path, pin string) ([]byte, error) {
	if !json.Valid(raw) {
		return nil, errors.New("invalid endpoint service config for App pin migration")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if root, _ := decoder.Token(); root != json.Delim('{') {
		return nil, errors.New("endpoint service configuration must be an object")
	}
	var next bytes.Buffer
	next.WriteByte('{')
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name := token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		if strings.EqualFold(name, "uiExecutable") || strings.EqualFold(name, "uiCodeIdentity") {
			continue
		}
		key, _ := json.Marshal(name)
		next.Write(key)
		next.WriteByte(':')
		next.Write(value)
		next.WriteByte(',')
	}
	executable, _ := json.Marshal(path)
	identity, _ := json.Marshal(pin)
	next.WriteString(`"uiExecutable":`)
	next.Write(executable)
	next.WriteString(`,"uiCodeIdentity":`)
	next.Write(identity)
	next.WriteByte('}')
	if next.Len() > maxUIConfigSize {
		return nil, errors.New("updated endpoint service configuration exceeds its format limits")
	}
	return next.Bytes(), nil
}

func configDigest(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func configChangeTarget(change uiConfigChange, current string, restore bool) (want, backup string, replace bool, err error) {
	source, want, backup := change.Before, change.After, afterUIConfig
	if restore {
		source, want, backup = change.After, change.Before, beforeUIConfig
	}
	if current == want {
		return want, backup, false, nil
	}
	if current != source {
		return "", "", false, errors.New("service configuration changed outside the App upgrade transaction")
	}
	return want, backup, true, nil
}
