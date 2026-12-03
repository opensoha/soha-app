package endpointservice

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// OnboardingKeys is persisted only by the privileged service. Proof excludes
// the private keys and remains bound to the original device challenge.
type OnboardingKeys struct {
	ControlKeyPEM []byte
	IngestKeyPEM  []byte
	Challenge     string
}

type OnboardingProof struct {
	ControlCSR            string
	ControlKeyFingerprint string
	IngestCSR             string
	IngestKeyFingerprint  string
	Challenge             string
}

func NewOnboardingKeys() (OnboardingKeys, error) {
	control, err := generateOnboardingKey()
	if err != nil {
		return OnboardingKeys{}, err
	}
	ingest, err := generateOnboardingKey()
	if err != nil {
		clear(control)
		return OnboardingKeys{}, err
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		clear(control)
		clear(ingest)
		return OnboardingKeys{}, err
	}
	return OnboardingKeys{ControlKeyPEM: control, IngestKeyPEM: ingest, Challenge: base64.RawURLEncoding.EncodeToString(random[:])}, nil
}

func generateOnboardingKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func (keys OnboardingKeys) Proof() (OnboardingProof, error) {
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(keys.Challenge)
	if err != nil || len(challenge) != 32 {
		return OnboardingProof{}, errors.New("invalid onboarding challenge")
	}
	control, cFingerprint, err := proveOnboardingKey(keys.ControlKeyPEM)
	if err != nil {
		return OnboardingProof{}, err
	}
	ingest, iFingerprint, err := proveOnboardingKey(keys.IngestKeyPEM)
	if err != nil {
		return OnboardingProof{}, err
	}
	if cFingerprint == iFingerprint {
		return OnboardingProof{}, errors.New("onboarding scopes require distinct keys")
	}
	return OnboardingProof{ControlCSR: control, ControlKeyFingerprint: cFingerprint, IngestCSR: ingest, IngestKeyFingerprint: iFingerprint, Challenge: keys.Challenge}, nil
}

func proveOnboardingKey(raw []byte) (string, string, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return "", "", errors.New("invalid onboarding key")
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return "", "", errors.New("onboarding key requires P-256")
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), fmt.Sprintf("sha256:%x", sha256.Sum256(spki)), nil
}

// VerifyOnboardingCertificate verifies the issued endpoint credential against
// the scope, negotiated CA, and the exact locally prepared private key.
func VerifyOnboardingCertificate(certPEM, caPEM, keyPEM []byte, scope, runtimeID string, now time.Time) error {
	if (scope != "network-control" && scope != "network-ingest") || !identifierPattern.MatchString(runtimeID) ||
		len(certPEM) > maxPEMBytes || len(caPEM) > maxPEMBytes || now.IsZero() {
		return errors.New("invalid endpoint certificate envelope")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || pair.Leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("endpoint certificate does not match the prepared key")
	}
	leaf := pair.Leaf
	if err := validateClientIdentity(leaf.URIs, scope, runtimeID); err != nil || len(leaf.URIs) != 1 {
		return errors.New("endpoint certificate scope or runtime is invalid")
	}
	if leaf.URIs[0].String() != "spiffe://opensoha.local/"+scope+"/endpoint/"+runtimeID {
		return errors.New("endpoint certificate URI is not canonical")
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return errors.New("endpoint certificate requires client-auth usage")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return errors.New("endpoint certificate issuing CA is invalid")
	}
	intermediates := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return errors.New("endpoint certificate chain is invalid")
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return errors.New("endpoint certificate could not be verified")
	}
	return nil
}
