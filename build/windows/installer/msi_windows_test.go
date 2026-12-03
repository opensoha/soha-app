//go:build windows

package main

import "testing"

func TestMSICommandArguments(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		preset string
		valid  bool
	}{
		{"launch", []string{"launch"}, "", true},
		{"launch extra argument", []string{"launch", testNewProduct}, "", false},
		{"apply without preset", []string{"msi-apply", testNewProduct}, "", true},
		{"apply empty MSI property", []string{"msi-apply", testNewProduct, ""}, "", true},
		{"apply with origin", []string{"msi-apply", testNewProduct, "https://soha.example/"}, "https://soha.example", true},
		{"reject origin with path", []string{"msi-apply", testNewProduct, "https://soha.example/path"}, "", false},
		{"rollback needs product", []string{"msi-rollback"}, "", false},
		{"commit", []string{"msi-commit", testNewProduct}, "", true},
		{"remove refuses extra data", []string{"msi-remove", testNewProduct, "unexpected"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, preset, err := parseMSICommand(tc.args)
			if (err == nil) != tc.valid || preset != tc.preset {
				t.Fatalf("parseMSICommand(%q) preset %q, error %v, want preset %q and valid %v", tc.args, preset, err, tc.preset, tc.valid)
			}
		})
	}
}
