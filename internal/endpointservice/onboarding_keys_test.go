package endpointservice

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func TestOnboardingProofUsesDistinctStableKeys(t *testing.T) {
	keys, err := NewOnboardingKeys()
	if err != nil {
		t.Fatal(err)
	}
	first, err := keys.Proof()
	if err != nil {
		t.Fatal(err)
	}
	next, err := keys.Proof()
	if err != nil {
		t.Fatal(err)
	}
	if first.ControlKeyFingerprint == first.IngestKeyFingerprint ||
		first.ControlKeyFingerprint != next.ControlKeyFingerprint ||
		first.IngestKeyFingerprint != next.IngestKeyFingerprint ||
		first.Challenge != next.Challenge {
		t.Fatal("retry changed the onboarding key binding")
	}
}

func TestOnboardingCertificateRejectsScopeSwap(t *testing.T) {
	keys, err := NewOnboardingKeys()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := keys.Proof()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(proof.ControlCSR))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{{Scheme: "spiffe", Host: "opensoha.local", Path: "/network-control/endpoint/endpoint-01"}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	if err := VerifyOnboardingCertificate(certPEM, rootPEM, keys.ControlKeyPEM, "network-control", "endpoint-01", now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOnboardingCertificate(certPEM, rootPEM, keys.ControlKeyPEM, "network-ingest", "endpoint-01", now); err == nil {
		t.Fatal("control certificate accepted as ingest")
	}
	if err := VerifyOnboardingCertificate(certPEM, rootPEM, keys.IngestKeyPEM, "network-control", "endpoint-01", now); err == nil {
		t.Fatal("control certificate accepted with ingest key")
	}
}
