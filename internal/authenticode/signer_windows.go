//go:build windows

package authenticode

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Identity identifies the validated publisher by its leaf subject and key.
type Identity struct {
	SubjectSHA256 [sha256.Size]byte
	KeySHA256     [sha256.Size]byte
}

var (
	wintrust          = windows.NewLazySystemDLL("wintrust.dll")
	providerData      = wintrust.NewProc("WTHelperProvDataFromStateData")
	providerSigner    = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	signerCertificate = wintrust.NewProc("WTHelperGetProvCertFromChain")
)

// Signer returns the primary signer from Windows' verified Authenticode
// provider state. Callers establish the executable's installation provenance.
func Signer(path string) (Identity, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Identity{}, err
	}
	file, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return Identity{}, err
	}
	defer func() { _ = windows.CloseHandle(file) }()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(file, &info); err != nil {
		return Identity{}, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return Identity{}, errors.New("authenticode verification requires a regular executable")
	}
	input := windows.WinTrustFileInfo{
		Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: name, File: file,
	}
	trust := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&input),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
	}
	defer func() {
		trust.StateAction = windows.WTD_STATEACTION_CLOSE
		_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &trust)
	}()
	if err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &trust); err != nil {
		return Identity{}, fmt.Errorf("verify Authenticode trust: %w", err)
	}
	certificate, err := verifiedLeaf(trust.StateData)
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		SubjectSHA256: sha256.Sum256(certificate.RawSubject),
		KeySHA256:     sha256.Sum256(certificate.RawSubjectPublicKeyInfo),
	}, nil
}

func verifiedLeaf(state windows.Handle) (*x509.Certificate, error) {
	for _, proc := range []*windows.LazyProc{providerData, providerSigner, signerCertificate} {
		if err := proc.Find(); err != nil {
			return nil, err
		}
	}
	data, _, _ := providerData.Call(uintptr(state))
	if data == 0 {
		return nil, errors.New("missing verified Authenticode provider state")
	}
	signer, _, _ := providerSigner.Call(data, 0, 0, 0)
	if signer == 0 {
		return nil, errors.New("missing verified primary Authenticode signer")
	}
	context, _, _ := signerCertificate.Call(signer, 0)
	if context == 0 {
		return nil, errors.New("missing verified Authenticode signer certificate")
	}
	// The first two fields of CRYPT_PROVIDER_CERT are the size and native
	// CERT_CONTEXT pointer. Windows retains both until WTD_STATEACTION_CLOSE.
	type providerCertificate struct {
		Size    uint32
		Context *windows.CertContext
	}
	native := *(**providerCertificate)(unsafe.Pointer(&context))
	if native.Size < uint32(unsafe.Sizeof(providerCertificate{})) || native.Context == nil ||
		native.Context.EncodedCert == nil || native.Context.Length == 0 || native.Context.Length > 1<<20 {
		return nil, errors.New("invalid verified Authenticode signer certificate")
	}
	der := unsafe.Slice(native.Context.EncodedCert, native.Context.Length)
	return x509.ParseCertificate(der)
}
