//go:build !windows && !darwin && !linux

package endpointservice

import "context"

func CallHostedAlias(context.Context) (string, error) {
	return "", ErrIPCUnsupported
}
