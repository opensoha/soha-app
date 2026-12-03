//go:build darwin && cgo

package endpointservice

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func darwinTestCodeHash(t *testing.T, path string) string {
	t.Helper()
	output, err := exec.Command("/usr/bin/codesign", "-d", "--verbose=4", path).CombinedOutput()
	if err != nil {
		t.Fatalf("read native code identity: %v", err)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if hash, ok := strings.CutPrefix(line, "CDHash="); ok {
			return "cdhash:" + strings.TrimSpace(hash)
		}
	}
	t.Fatal("native executable has no CodeDirectory hash")
	return ""
}

func TestDarwinCodeRequirement(t *testing.T) {
	const hash = "0123456789abcdef0123456789abcdef01234567"
	tests := []struct {
		name, identity, requirement string
		valid                       bool
	}{
		{name: "cdhash", identity: "cdhash:" + hash, requirement: `cdhash H"` + hash + `"`, valid: true},
		{name: "sha256 cdhash", identity: "cdhash:" + hash + hash[:24], requirement: `cdhash H"` + hash + hash[:24] + `"`, valid: true},
		{name: "publisher", identity: "team:ABCDEFGHIJ/com.example.Soha-App", requirement: `anchor apple generic and identifier "com.example.Soha-App" and certificate leaf[subject.OU] = "ABCDEFGHIJ"`, valid: true},
		{name: "empty", identity: ""},
		{name: "empty cdhash", identity: "cdhash:"},
		{name: "short cdhash", identity: "cdhash:" + hash[:39]},
		{name: "long cdhash", identity: "cdhash:" + hash + "0"},
		{name: "uppercase cdhash", identity: "cdhash:0123456789ABCDEF0123456789abcdef01234567"},
		{name: "quoted cdhash", identity: `cdhash:0123456789abcdef0123456789abcdef0123"`},
		{name: "short team", identity: "team:ABCDEFGHI/com.example.Soha"},
		{name: "long team", identity: "team:ABCDEFGHIJK/com.example.Soha"},
		{name: "lowercase team", identity: "team:abcdefghij/com.example.Soha"},
		{name: "missing slash", identity: "team:ABCDEFGHIJcom.example.Soha"},
		{name: "empty bundle", identity: "team:ABCDEFGHIJ/"},
		{name: "extra slash", identity: "team:ABCDEFGHIJ/com.example/Soha"},
		{name: "bundle space", identity: "team:ABCDEFGHIJ/com.example Soha"},
		{name: "bundle quote", identity: `team:ABCDEFGHIJ/com.example"Soha`},
		{name: "bundle semicolon", identity: "team:ABCDEFGHIJ/com.example;Soha"},
		{name: "bundle newline", identity: "team:ABCDEFGHIJ/com.example\nSoha"},
		{name: "unknown prefix", identity: "sha256:" + hash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requirement, err := parseDarwinCodeRequirement(tt.identity)
			if tt.valid {
				if err != nil {
					t.Fatal(err)
				}
				if requirement != tt.requirement {
					t.Fatalf("requirement = %q, want %q", requirement, tt.requirement)
				}
				return
			}
			if err == nil || requirement != "" {
				t.Fatalf("invalid identity %q produced requirement %q", tt.identity, requirement)
			}
		})
	}
}

func TestDarwinUIPresenceAuthenticatesSocketPeerCode(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	presence, err := NewUIProcessPresence(Config{AllowedUserUID: &uid, UIExecutable: executable, UICodeIdentity: darwinTestCodeHash(t, executable)})
	if err != nil {
		t.Fatal(err)
	}
	// Darwin Unix socket paths cannot include the test runner's long temporary path.
	directory, err := os.MkdirTemp("/private/tmp", "soha-ui-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(directory, "ui.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	now := time.Now().UTC()
	if err := presence.Observe(server, now); err != nil {
		t.Fatal(err)
	}
	if state, _ := presence.Snapshot(now); state != "online" {
		t.Fatal("authenticated native process was not online")
	}
	other, err := NewUIProcessPresence(Config{AllowedUserUID: &uid, UIExecutable: "/bin/sleep", UICodeIdentity: darwinTestCodeHash(t, "/bin/sleep")})
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Observe(server, now); err == nil {
		t.Fatal("another executable under the same UID impersonated the pinned UI")
	}
	if state, _ := other.Snapshot(now); state != "offline" {
		t.Fatal("rejected process changed UI presence")
	}
}
