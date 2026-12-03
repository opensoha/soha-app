//go:build windows

package main

import (
	"context"
	"log/slog"
	"net"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

func windowsEnrollmentCapabilities(ctx context.Context, config endpointservice.Config) ([]string, error) {
	if err := configureBundledComponents(&config); err != nil {
		return nil, err
	}
	uiPresence, err := endpointservice.NewUIProcessPresence(config)
	if err != nil {
		return nil, err
	}
	capabilities, _, err := endpointRuntimeCapabilities(ctx, config, uiPresence)
	return capabilities, err
}

func runEndpointOnboarding(ctx context.Context, onboarding *endpointservice.OnboardingService, logger *slog.Logger) error {
	return runEndpointOnboardingWithListener(ctx, onboarding, logger, func() (net.Listener, error) {
		if sid := onboarding.BoundSID(); sid != "" {
			return endpointservice.ListenIPC(sid)
		}
		return endpointservice.ListenBootstrapIPC()
	})
}
