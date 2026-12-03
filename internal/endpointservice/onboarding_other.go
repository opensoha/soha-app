//go:build !windows && !darwin && !linux

package endpointservice

import (
	"context"
	"net"
	"path/filepath"
)

func DialOnboardingIPC(context.Context) (net.Conn, error) { return nil, ErrIPCUnsupported }

func prepareOnboardingRuntimeState(parent, runtimeID string) (string, error) {
	return filepath.Join(parent, runtimeID), nil
}
