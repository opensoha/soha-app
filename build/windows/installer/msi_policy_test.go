//go:build windows

package main

import "testing"

const (
	testOldProduct = "{12345678-ABCD-ABCD-ABCD-123456789ABC}"
	testNewProduct = "{92345678-ABCD-ABCD-ABCD-123456789ABC}"
)

func TestMSIProductCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"canonical", testOldProduct, testOldProduct},
		{"case", "{12345678-abcd-abcd-abcd-123456789abc}", testOldProduct},
		{"missing braces", "12345678-ABCD-ABCD-ABCD-123456789ABC", ""},
		{"zero GUID", "{00000000-0000-0000-0000-000000000000}", ""},
		{"path suffix", testOldProduct + `\..`, ""},
		{"invalid hexadecimal", "{12345678-ABCD-ABCD-ABCD-123456789ABG}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseProductCode(tc.raw)
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("parseProductCode(%q) = %q, %v, want %q", tc.raw, got, err, tc.want)
			}
		})
	}
}

func TestMSIOwnerPaths(t *testing.T) {
	for _, tc := range []struct {
		name      string
		candidate string
		valid     bool
	}{
		{"installed release", "release-1234", true},
		{"not yet installed", ".staging-1234", false},
		{"parent traversal", `..\release-1234`, false},
		{"absolute path", `C:\release-1234`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := msiOwner{ProductCode: testOldProduct, Candidate: tc.candidate}
			if owner.valid() != tc.valid {
				t.Fatalf("owner.valid() for %q, want %v", tc.candidate, tc.valid)
			}
		})
	}
}

func TestMSIJournalPermitsOnlyItsPreviousAndReadyOwners(t *testing.T) {
	previous := &msiOwner{ProductCode: testOldProduct, Candidate: "release-100"}
	candidate := &msiOwner{ProductCode: testNewProduct, Candidate: "release-200"}
	for _, tc := range []struct {
		name     string
		previous *msiOwner
		owner    *msiOwner
		ready    bool
		allowed  bool
	}{
		{"fresh install", nil, nil, false, true},
		{"upgrade still reversible", previous, previous, true, true},
		{"candidate is unfinished", previous, candidate, false, false},
		{"candidate is ready and published", previous, candidate, true, true},
		{"correct product wrong release", previous, &msiOwner{testNewProduct, "release-999"}, true, false},
		{"correct release wrong product", previous, &msiOwner{testOldProduct, "release-200"}, true, false},
		{"missing old marker", previous, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			journal := msiTransaction{ProductCode: testNewProduct, PreviousOwner: tc.previous, Ready: tc.ready}
			if journal.permitsOwner(tc.owner, candidate.Candidate) != tc.allowed {
				t.Fatalf("journal.permitsOwner(%+v), want %v", tc.owner, tc.allowed)
			}
		})
	}
}
