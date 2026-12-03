//go:build darwin && !cgo

package endpointservice

func NewDarwinOnboardingService(string, string, string, uint32) (*OnboardingService, error) {
	return nil, ErrIPCUnsupported
}
