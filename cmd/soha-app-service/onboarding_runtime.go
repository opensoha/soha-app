//go:build windows || darwin || linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

func runEndpointOnboardingWithListener(ctx context.Context, onboarding *endpointservice.OnboardingService, logger *slog.Logger, listen func() (net.Listener, error), cleanups ...*endpointservice.EndpointLocalCleanup) error {
	var cleanup *endpointservice.EndpointLocalCleanup
	if len(cleanups) != 0 {
		cleanup = cleanups[0]
	}
	for ctx.Err() == nil {
		config, active, err := onboarding.ActiveConfig()
		if err != nil && !errors.Is(err, endpointservice.ErrEndpointCredentialsRecovery) {
			return err
		}
		var run func(context.Context) error
		if active {
			runtime, runtimeErr := newEndpointRuntimeFromConfig(config, resolvedVersion(), logger)
			if runtimeErr == nil {
				runtime.onboarding = onboarding
				runtime.cleanup = cleanup
				run = runtime.Run
			} else {
				logger.Warn("endpoint runtime activation will retry", "event", "endpoint_onboarding.activation.retry")
			}
		}
		activated := run != nil
		if !activated {
			listener, err := listen()
			if err != nil {
				return err
			}
			run = func(ctx context.Context) error {
				return endpointservice.ServeEndpointIPC(ctx, listener, nil, logger, onboarding, cleanup)
			}
		}
		maintenance := activated || onboarding.RecoveryConfirmationPending()
		reload, err := runEndpointGeneration(ctx, run, onboarding, logger, maintenance, active && !activated)
		if !reload || err != nil {
			return err
		}
	}
	return nil
}

func runEndpointGeneration(ctx context.Context, run func(context.Context) error, onboarding *endpointservice.OnboardingService, logger *slog.Logger, maintain, retryActivation bool) (bool, error) {
	current, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- run(current) }()
	var retry <-chan time.Time
	if retryActivation {
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		retry = timer.C
	}
	var maintenanceDone <-chan struct{}
	if maintain {
		maintenance := make(chan struct{})
		maintenanceDone = maintenance
		go func() {
			defer close(maintenance)
			maintainEndpointCredentials(current, onboarding, logger)
		}()
	}
	reload := false
	var err error
	select {
	case <-onboarding.Changed():
		reload = true
	case <-retry:
		reload = true
	case <-ctx.Done():
	case err = <-done:
		done = nil
	}
	stop()
	if done != nil {
		err = <-done
	}
	if maintenanceDone != nil {
		<-maintenanceDone
	}
	return reload, err
}

func maintainEndpointCredentials(ctx context.Context, onboarding *endpointservice.OnboardingService, logger *slog.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		step, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := onboarding.MaintainCredentials(step)
		cancel()
		if err != nil && ctx.Err() == nil {
			logger.Warn("endpoint credential maintenance incomplete", "event", "endpoint_onboarding.credentials.retry")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
