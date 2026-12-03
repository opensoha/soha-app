//go:build darwin || linux

package main

import (
	"context"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

// Set only by stable release packaging.
var hostedAllocatorURL string

func runUnixEndpointOnboarding(service *endpointservice.OnboardingService, uid uint32, cleanup *endpointservice.EndpointLocalCleanup) error {
	service.SetEnrollmentCapabilities(func(ctx context.Context, config endpointservice.Config) ([]string, error) {
		presence, err := endpointservice.NewUIProcessPresence(config)
		if err != nil {
			return nil, err
		}
		capabilities, _, err := endpointRuntimeCapabilities(ctx, config, presence)
		return capabilities, err
	})
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	return runEndpointOnboardingWithListener(ctx, service, logger, func() (net.Listener, error) {
		return endpointservice.ListenIPC(endpointservice.UnixDesktopIPCIdentity(uid))
	}, cleanup)
}
