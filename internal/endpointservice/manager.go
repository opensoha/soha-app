package endpointservice

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	api "github.com/opensoha/soha/contracts/gen/go/sohaapi"
	"io"
	"log/slog"
	randv2 "math/rand/v2"
	"slices"
	"sync"
	"time"
)

const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateDegraded     = "degraded"
	shutdownTimeout   = 10 * time.Second
	heartbeatRetryMax = 30 * time.Second
)

type RuntimeControl interface {
	Connect(context.Context, VPNConnectRequest) (VPNConnectResult, error)
	Configuration(context.Context) (RuntimeMessage, error)
	MihomoSource(context.Context, string) (MihomoSource, error)
	Report(context.Context, ConfigurationApplied) error
	Renew(context.Context, LeaseRenewRequest) (LeaseRenewResult, error)
	Revoke(context.Context, LeaseRevoke) error
}

type ConfigurationExecutor interface {
	Apply(context.Context, ConfigurationDesired, time.Time) ApplyOutcome
	Disable(context.Context) error
}

type MihomoAppCoordinator interface {
	MihomoAppStatus() (MihomoAppStatus, error)
	ConfigureMihomoApp(context.Context, MihomoAppInput) (MihomoAppStatus, error)
	SelectMihomoApp(context.Context, string) (MihomoAppStatus, error)
	RefreshMihomoApp(context.Context) (MihomoAppStatus, error)
	ClearMihomoApp(context.Context) (MihomoAppStatus, error)
}

type Telemetry interface {
	Heartbeat(context.Context, Status) error
}

type ManagerOptions struct {
	Channels                   *ChannelManager
	ControlURL                 string
	ConfigurationStatePath     string
	Admission                  *AdmissionManager
	UIPresence                 *UIProcessPresence
	RequireManagedLogin        bool
	ManagedCredentialExpiry    func() time.Time
	ManagedCredentialsReleased func() bool
	CheckVPNHealth             func(context.Context) error
	RuntimeID                  string
	DeviceID                   string
	PollInterval               time.Duration
	HeartbeatInterval          time.Duration
	RenewBefore                time.Duration
	MaxClockSkew               time.Duration
}

type ConnectInput struct {
	IntentID         string   `json:"intentId,omitempty"`
	IntentToken      string   `json:"intentToken,omitempty"`
	RequestID        string   `json:"requestId,omitempty"`
	SiteID           string   `json:"siteId"`
	NetworkSpaceID   string   `json:"networkSpaceId"`
	GatewayID        string   `json:"gatewayId,omitempty"`
	Mode             string   `json:"mode"`
	ResourceIDs      []string `json:"resourceIds"`
	AccessGrantID    string   `json:"accessGrantId,omitempty"`
	AccessGrantToken string   `json:"accessGrantToken,omitempty"`
}

type Status struct {
	PathMode               string           `json:"pathMode,omitempty"`
	ActiveRelayID          string           `json:"activeRelayId,omitempty"`
	RoutingFlavor          string           `json:"routingFlavor,omitempty"`
	CoexistenceMode        string           `json:"coexistenceMode,omitempty"`
	ChannelControls        *ChannelStatus   `json:"channelControls,omitempty"`
	PresenceState          string           `json:"presenceState,omitempty"`
	PresenceLastReceivedAt *time.Time       `json:"presenceLastReceivedAt,omitempty"`
	PresenceEpoch          int              `json:"presenceEpoch,omitempty"`
	ProfileID              string           `json:"profileId,omitempty"`
	ProfileRevision        int              `json:"profileRevision,omitempty"`
	Selection              string           `json:"selection,omitempty"`
	SelectionReason        string           `json:"selectionReason,omitempty"`
	DecisionID             string           `json:"decisionId,omitempty"`
	Phase                  string           `json:"phase,omitempty"`
	ProbeResults           []VPNProbeResult `json:"probeResults,omitempty"`
	ProbeMeasuredAt        *time.Time       `json:"probeMeasuredAt,omitempty"`
	FailoverOnDisconnect   bool             `json:"failoverOnDisconnect,omitempty"`
	RetryCooldownSeconds   int              `json:"retryCooldownSeconds,omitempty"`
	MaxAttempts            int              `json:"maxAttempts,omitempty"`
	ConnectedAt            *time.Time       `json:"connectedAt,omitempty"`
	TunnelIP               string           `json:"tunnelIP,omitempty"`

	State                 string     `json:"state"`
	RuntimeID             string     `json:"runtimeId"`
	DeviceID              string     `json:"deviceId"`
	SiteID                string     `json:"siteId,omitempty"`
	NetworkSpaceID        string     `json:"networkSpaceId,omitempty"`
	Mode                  string     `json:"mode,omitempty"`
	ResourceIDs           []string   `json:"resourceIds,omitempty"`
	SessionID             string     `json:"sessionId,omitempty"`
	GatewayID             string     `json:"gatewayId,omitempty"`
	ConfigurationVersion  int        `json:"configurationVersion"`
	PolicyVersion         int        `json:"policyVersion"`
	ValidUntil            time.Time  `json:"validUntil,omitempty"`
	SessionValidUntil     *time.Time `json:"sessionValidUntil,omitempty"`
	MihomoMode            string     `json:"mihomoMode,omitempty"`
	MihomoProfileID       string     `json:"mihomoProfileId,omitempty"`
	MihomoProfileRevision int        `json:"mihomoProfileRevision,omitempty"`
	MihomoPolicyVersion   int        `json:"mihomoPolicyVersion,omitempty"`
	UptimeSeconds         int64      `json:"uptimeSeconds"`
	Diagnostic            string     `json:"diagnostic,omitempty"`
}

type Manager struct {
	proxyReceiptPending bool
	options             ManagerOptions
	control             RuntimeControl
	executor            ConfigurationExecutor
	telemetry           Telemetry
	logger              *slog.Logger
	startedAt           time.Time
	now                 func() time.Time

	intervalJitter func(time.Duration) time.Duration
	heartbeatWait  func(context.Context, time.Duration) bool

	operationMu                        sync.Mutex
	stateMu                            sync.RWMutex
	pollInterval                       time.Duration
	heartbeatInterval                  time.Duration
	status                             Status
	leaseIDs                           []string
	sessionUntil                       time.Time
	nextRenewAt                        time.Time
	appliedVersion                     int
	appliedProjectionFingerprint       string
	appliedProjectionPolicyFingerprint string
	appliedHash                        string
	disabled                           bool
	cleanupReason                      string
	presenceBootID                     string
	configurationFloor                 configurationFloor
}

func NewManager(options ManagerOptions, control RuntimeControl, executor ConfigurationExecutor, telemetry Telemetry, logger *slog.Logger) (*Manager, error) {
	if !identifierPattern.MatchString(options.RuntimeID) || !identifierPattern.MatchString(options.DeviceID) || control == nil || executor == nil || logger == nil || options.PollInterval <= 0 || options.PollInterval > 5*time.Minute || options.HeartbeatInterval <= 0 || options.HeartbeatInterval > 5*time.Minute || options.RenewBefore <= 0 || options.RenewBefore > 2*time.Minute || options.MaxClockSkew <= 0 || options.MaxClockSkew > 5*time.Minute {
		return nil, errors.New("endpoint manager dependencies and intervals are invalid")
	}
	if options.RequireManagedLogin && (options.UIPresence == nil || options.UIPresence.strict == nil || options.ManagedCredentialExpiry == nil || options.ManagedCredentialsReleased == nil) {
		return nil, errors.New("endpoint manager requires protected onboarding and login state")
	}
	now := time.Now
	manager := &Manager{options: options, control: control, executor: executor, telemetry: telemetry, logger: logger, now: now, startedAt: now().UTC(), intervalJitter: runtimeIntervalJitter, heartbeatWait: waitFor, pollInterval: options.PollInterval, heartbeatInterval: options.HeartbeatInterval, presenceBootID: randomID(), disabled: true, status: Status{State: StateDisconnected, RuntimeID: options.RuntimeID, DeviceID: options.DeviceID}}
	if err := manager.restoreConfigurationFloor(); err != nil {
		return nil, err
	}
	return manager, nil
}

func (manager *Manager) Connect(ctx context.Context, input ConnectInput) (Status, error) {
	if input.IntentID != "" || input.IntentToken != "" {
		return manager.connectManaged(ctx, input)
	}
	manager.operationMu.Lock()
	defer manager.operationMu.Unlock()
	if input.Mode == "" {
		input.Mode = "external_vpn"
	}
	if !identifierPattern.MatchString(input.SiteID) || !identifierPattern.MatchString(input.NetworkSpaceID) || (input.GatewayID != "" && !identifierPattern.MatchString(input.GatewayID)) || !validConnectScope(input.Mode, input.ResourceIDs, input.AccessGrantID, input.AccessGrantToken) {
		return manager.Status(), errors.New("VPN connection scope is invalid")
	}
	input.ResourceIDs = slices.Clone(input.ResourceIDs)
	slices.Sort(input.ResourceIDs)
	manager.stateMu.RLock()
	active := manager.status.SessionID != "" || manager.cleanupReason != ""
	manager.stateMu.RUnlock()
	if active {
		return manager.Status(), errors.New("endpoint session must be disconnected before reconnecting")
	}
	manager.update(func(status *Status) {
		status.State, status.Diagnostic = StateConnecting, ""
		status.SiteID, status.NetworkSpaceID = input.SiteID, input.NetworkSpaceID
		status.Mode, status.ResourceIDs = input.Mode, slices.Clone(input.ResourceIDs)
	})
	result, err := manager.control.Connect(ctx, VPNConnectRequest{RequestID: randomID(), SiteID: input.SiteID, NetworkSpaceID: input.NetworkSpaceID, GatewayID: input.GatewayID, Mode: input.Mode, ResourceIDs: slices.Clone(input.ResourceIDs), AccessGrantID: input.AccessGrantID, AccessGrantToken: input.AccessGrantToken})
	if err != nil {
		manager.degrade("vpn_connect_failed")
		return manager.Status(), fmt.Errorf("request VPN connection: %w", err)
	}
	return manager.acceptVPNConnection(ctx, result, input.Mode)
}

func (manager *Manager) acceptVPNConnection(ctx context.Context, result VPNConnectResult, mode string) (Status, error) {
	if result.Decision != "allow" || !identifierPattern.MatchString(result.SessionID) || !identifierPattern.MatchString(result.GatewayID) || result.ConfigurationVersion < 1 || result.PolicyVersion < 1 || !validLeaseShape(mode, len(result.NetworkLeases), len(result.ResourceLeases)) || !result.ValidUntil.After(manager.now().UTC()) {
		manager.update(func(status *Status) {
			status.State, status.Diagnostic = StateDisconnected, fallback(result.ReasonCode, "authorization_denied")
		})
		return manager.Status(), fmt.Errorf("VPN connection denied: %s", fallback(result.ReasonCode, "authorization_denied"))
	}
	leaseIDs := leaseIDs(result.NetworkLeases, result.ResourceLeases)
	if len(leaseIDs) != len(result.NetworkLeases)+len(result.ResourceLeases) {
		manager.update(func(status *Status) { status.State, status.Diagnostic = StateDisconnected, "invalid_leases" })
		return manager.Status(), errors.New("network control returned invalid lease IDs")
	}
	manager.stateMu.Lock()
	manager.status.SessionID, manager.status.GatewayID = result.SessionID, result.GatewayID
	manager.status.ConfigurationVersion, manager.status.PolicyVersion = result.ConfigurationVersion, result.PolicyVersion
	manager.sessionUntil = result.ValidUntil.UTC()
	manager.leaseIDs = leaseIDs
	manager.nextRenewAt = renewalTime(manager.now().UTC(), manager.sessionUntil, manager.options.RenewBefore)
	manager.stateMu.Unlock()
	if err := manager.syncConfiguration(ctx); err != nil {
		cleanupErr := manager.cleanupFailedVPN(ctx)
		return manager.Status(), errors.Join(err, cleanupErr)
	}
	return manager.Status(), nil
}

func (manager *Manager) Disconnect(ctx context.Context) (Status, error) {
	manager.operationMu.Lock()
	defer manager.operationMu.Unlock()
	return manager.disconnectLocked(ctx, "user_disconnected")
}

func (manager *Manager) MihomoAppStatus() (MihomoAppStatus, error) {
	coordinator, ok := manager.executor.(MihomoAppCoordinator)
	if !ok {
		return MihomoAppStatus{}, errors.New("mihomo app subscription is unavailable")
	}
	return coordinator.MihomoAppStatus()
}

func (manager *Manager) ConfigureMihomoApp(ctx context.Context, input MihomoAppInput) (MihomoAppStatus, error) {
	manager.operationMu.Lock()
	defer manager.operationMu.Unlock()
	coordinator, ok := manager.executor.(MihomoAppCoordinator)
	if !ok {
		return MihomoAppStatus{}, errors.New("mihomo app subscription is unavailable")
	}
	return coordinator.ConfigureMihomoApp(ctx, input)
}

func (manager *Manager) SelectMihomoApp(ctx context.Context, selectedProxy string) (MihomoAppStatus, error) {
	manager.operationMu.Lock()
	defer manager.operationMu.Unlock()
	coordinator, ok := manager.executor.(MihomoAppCoordinator)
	if !ok {
		return MihomoAppStatus{}, errors.New("mihomo app subscription is unavailable")
	}
	return coordinator.SelectMihomoApp(ctx, selectedProxy)
}

func (manager *Manager) RefreshMihomoApp(ctx context.Context) (MihomoAppStatus, error) {
	manager.operationMu.Lock()
	defer manager.operationMu.Unlock()
	coordinator, ok := manager.executor.(MihomoAppCoordinator)
	if !ok {
		return MihomoAppStatus{}, errors.New("mihomo app subscription is unavailable")
	}
	return coordinator.RefreshMihomoApp(ctx)
}

func (manager *Manager) ClearMihomoApp(ctx context.Context) (MihomoAppStatus, error) {
	manager.operationMu.Lock()
	defer manager.operationMu.Unlock()
	coordinator, ok := manager.executor.(MihomoAppCoordinator)
	if !ok {
		return MihomoAppStatus{}, errors.New("mihomo app subscription is unavailable")
	}
	return coordinator.ClearMihomoApp(ctx)
}

func (manager *Manager) disconnectLocked(ctx context.Context, reason string) (Status, error) {
	manager.stateMu.RLock()
	sessionID, leaseIDs := manager.status.SessionID, slices.Clone(manager.leaseIDs)
	manager.stateMu.RUnlock()
	stateErr := manager.beginVPNCleanup(sessionID, leaseIDs, reason)
	localErr := manager.executor.Disable(ctx)
	var remoteErr error
	if sessionID != "" && len(leaseIDs) != 0 && (manager.options.ManagedCredentialsReleased == nil || !manager.options.ManagedCredentialsReleased()) {
		remoteErr = manager.control.Revoke(ctx, LeaseRevoke{SessionID: sessionID, LeaseIDs: leaseIDs, ReasonCode: reason, EffectiveAt: manager.now().UTC()})
	}
	if localErr == nil && remoteErr == nil {
		stateErr = errors.Join(stateErr, manager.finishVPNCleanup())
	}
	manager.stateMu.Lock()
	manager.disabled = localErr == nil
	if localErr != nil || remoteErr != nil || stateErr != nil {
		manager.status.State, manager.status.Diagnostic = StateDegraded, "disconnect_incomplete"
		manager.cleanupReason = reason
	} else {
		manager.cleanupReason = ""
		manager.leaseIDs = nil
		manager.sessionUntil, manager.nextRenewAt = time.Time{}, time.Time{}
		manager.appliedVersion = 0
		manager.status = Status{State: StateDisconnected, RuntimeID: manager.options.RuntimeID, DeviceID: manager.options.DeviceID}
	}
	status := manager.status
	manager.stateMu.Unlock()
	return status, errors.Join(localErr, remoteErr, stateErr)
}

func (manager *Manager) Cycle(ctx context.Context) error {
	manager.operationMu.Lock()
	defer manager.operationMu.Unlock()
	now := manager.now().UTC()
	manager.stateMu.RLock()
	cleanupReason := manager.cleanupReason
	disabled := manager.disabled
	active := manager.status.SessionID != ""
	sessionExpired := active && !manager.sessionUntil.IsZero() && !manager.sessionUntil.After(now)
	expired := (active || !manager.disabled) && !manager.status.ValidUntil.IsZero() && !manager.status.ValidUntil.After(now)
	renew := active && !manager.nextRenewAt.IsZero() && !manager.nextRenewAt.After(now)
	manager.stateMu.RUnlock()
	if cleanupReason != "" {
		_, err := manager.disconnectLocked(ctx, cleanupReason)
		return err
	}
	if manager.options.RequireManagedLogin && !manager.hasManagedLogin(now) {
		if active || !disabled {
			_, err := manager.disconnectLocked(ctx, "endpoint_onboarding_login_required")
			return err
		}
		return nil
	}
	if sessionExpired {
		_, err := manager.disconnectLocked(ctx, "lease_expired")
		return err
	}
	if expired {
		_, err := manager.disconnectLocked(ctx, "configuration_expired")
		return err
	}
	cycleCtx, cancel := manager.cycleContext(ctx)
	defer cancel()
	defer manager.enforceExpiry(ctx)
	ctx = cycleCtx
	if active && renew {
		if err := manager.renew(ctx, now); err != nil {
			manager.degrade("lease_renewal_failed")
			return err
		}
	}
	if err := manager.syncConfiguration(ctx); err != nil {
		return err
	}
	ctx, healthCancel := manager.cycleContext(ctx)
	defer healthCancel()
	manager.stateMu.RLock()
	active = manager.status.SessionID != ""
	manager.stateMu.RUnlock()
	if active && manager.options.CheckVPNHealth != nil {
		if err := manager.options.CheckVPNHealth(ctx); err != nil {
			return errors.Join(err, manager.rejectConfiguration(ctx, "vpn_tunnel_unhealthy"))
		}
	}
	return nil
}

func (manager *Manager) cycleContext(ctx context.Context) (context.Context, context.CancelFunc) {
	manager.stateMu.RLock()
	deadlines := []time.Time{manager.status.ValidUntil}
	if manager.status.SessionID != "" {
		deadlines = append(deadlines, manager.sessionUntil)
	}
	manager.stateMu.RUnlock()
	var deadline time.Time
	for _, until := range deadlines {
		if !until.IsZero() && (deadline.IsZero() || until.Before(deadline)) {
			deadline = until
		}
	}
	if !deadline.IsZero() {
		return context.WithDeadline(ctx, deadline)
	}
	return context.WithCancel(ctx)
}

func (manager *Manager) enforceExpiry(ctx context.Context) {
	now := manager.now().UTC()
	manager.stateMu.RLock()
	leaseExpired := manager.status.SessionID != "" && !manager.sessionUntil.IsZero() && !manager.sessionUntil.After(now)
	configurationExpired := !manager.disabled && !manager.status.ValidUntil.IsZero() && !manager.status.ValidUntil.After(now)
	manager.stateMu.RUnlock()
	if !leaseExpired && !configurationExpired {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	reason := "configuration_expired"
	if leaseExpired {
		reason = "lease_expired"
	}
	if _, err := manager.disconnectLocked(cleanup, reason); err != nil {
		manager.logger.Warn("expired endpoint cleanup failed", "event", "endpoint_network.expiry.failed")
	}
}

func (manager *Manager) Run(ctx context.Context) (retErr error) {
	if manager.options.Channels != nil {
		done := make(chan error, 1)
		go func() { done <- manager.options.Channels.Run(ctx) }()
		defer func() { retErr = errors.Join(retErr, <-done) }()
	}

	lifecycleDone := make(chan struct{})
	go func() { defer close(lifecycleDone); manager.watchNetworkLifecycle(ctx) }()
	defer func() { <-lifecycleDone }()
	poll := time.NewTimer(0)
	defer poll.Stop()
	if manager.options.Admission != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			for waitFor(ctx, 10*time.Second) {
				if err := manager.options.Admission.Check(ctx); err != nil && ctx.Err() == nil {
					manager.logger.Warn("endpoint admission check failed", "event", "endpoint_admission.check.failed")
				}
			}
		}()
		defer func() { <-done }()
	}
	var presenceDone <-chan struct{}
	if publisher, ok := manager.control.(EndpointPresenceControl); ok {
		done := make(chan struct{})
		presenceDone = done
		go func() { defer close(done); manager.runPresence(ctx, publisher) }()
	}
	defer func() {
		if presenceDone != nil {
			<-presenceDone
		}
	}()
	var heartbeatDone <-chan struct{}
	if manager.telemetry != nil {
		done := make(chan struct{})
		heartbeatDone = done
		go func() {
			defer close(done)
			manager.runHeartbeats(ctx)
		}()
	}
	defer func() {
		if heartbeatDone != nil {
			<-heartbeatDone
		}
	}()
	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
			_, err := manager.Disconnect(shutdownCtx)
			cancel()
			return err
		case <-poll.C:
			if err := manager.Cycle(ctx); err != nil && ctx.Err() == nil {
				manager.logger.Warn("endpoint network cycle failed", "event", "endpoint_network.cycle.failed", "error", err.Error())
			}
			poll.Reset(manager.nextPollDelay(manager.now().UTC()))
		}
	}
}

func (manager *Manager) runHeartbeats(ctx context.Context) {
	delay, retry := time.Duration(0), time.Second
	for {
		if delay > 0 && !manager.heartbeatWait(ctx, manager.intervalJitter(delay)) {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if err := manager.telemetry.Heartbeat(ctx, manager.Status()); err != nil {
			if ctx.Err() != nil {
				return
			}
			manager.logger.Warn("endpoint heartbeat failed", "event", "endpoint_network.heartbeat.failed", "error", err.Error())
			delay, retry = retry, min(retry*2, heartbeatRetryMax)
			continue
		}
		_, delay = manager.intervals()
		retry = time.Second
	}
}

func (manager *Manager) nextPollDelay(now time.Time) time.Duration {
	poll, _ := manager.intervals()
	delay := manager.intervalJitter(poll)
	manager.stateMu.RLock()
	deadlines := []time.Time{manager.status.ValidUntil, manager.sessionUntil, manager.nextRenewAt}
	active := manager.status.SessionID != ""
	manager.stateMu.RUnlock()
	if !active {
		deadlines = deadlines[:1]
	}
	if manager.options.RequireManagedLogin {
		deadlines = append(deadlines, manager.options.ManagedCredentialExpiry())
		_, observed := manager.options.UIPresence.strict.snapshot(now)
		if observed == nil {
			delay = min(delay, 5*time.Second)
		} else {
			deadlines = append(deadlines, observed.Add(uiPresenceTTL))
		}
	}
	for _, deadline := range deadlines {
		if deadline.IsZero() {
			continue
		}
		if untilDeadline := deadline.Sub(now); untilDeadline > 0 && untilDeadline < delay {
			delay = untilDeadline
		}
	}
	return delay
}

func (manager *Manager) hasManagedLogin(now time.Time) bool {
	presence := manager.options.UIPresence
	if presence == nil || presence.strict == nil {
		return false
	}
	if manager.options.RequireManagedLogin && !manager.options.ManagedCredentialExpiry().After(now) {
		return false
	}
	login, _ := presence.strict.snapshot(now)
	return login != nil
}

func (manager *Manager) applyRuntimeIntervals(intervals *RuntimeIntervals) {
	if intervals == nil || !validRuntimeInterval(intervals.HeartbeatIntervalSeconds) || !validRuntimeInterval(intervals.ConfigurationPollIntervalSeconds) {
		return
	}
	manager.stateMu.Lock()
	manager.heartbeatInterval = time.Duration(intervals.HeartbeatIntervalSeconds) * time.Second
	manager.pollInterval = time.Duration(intervals.ConfigurationPollIntervalSeconds) * time.Second
	manager.stateMu.Unlock()
}

func (manager *Manager) intervals() (time.Duration, time.Duration) {
	manager.stateMu.RLock()
	poll, heartbeat := manager.pollInterval, manager.heartbeatInterval
	manager.stateMu.RUnlock()
	if poll <= 0 {
		poll = manager.options.PollInterval
	}
	if heartbeat <= 0 {
		heartbeat = manager.options.HeartbeatInterval
	}
	return poll, heartbeat
}

func validRuntimeInterval(seconds int) bool {
	return seconds >= minRuntimeIntervalSeconds && seconds <= maxRuntimeIntervalSeconds
}

func runtimeIntervalJitter(delay time.Duration) time.Duration {
	span := delay / 5
	if span == 0 {
		return delay
	}
	return delay - span + time.Duration(randv2.Int64N(int64(2*span)+1))
}

func waitFor(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (manager *Manager) Status() Status {
	manager.stateMu.RLock()
	status := manager.status
	if !manager.sessionUntil.IsZero() && status.SessionID != "" {
		until := manager.sessionUntil
		status.SessionValidUntil = &until
	}
	manager.stateMu.RUnlock()
	if runtime, ok := manager.executor.(interface{ PathReadback() *WireGuardPathReadback }); ok {
		if paths := runtime.PathReadback(); paths != nil && len(paths.Observations) > 0 {
			status.PathMode = paths.Observations[0].Mode
			status.ActiveRelayID = paths.Observations[0].RelayID
			for _, path := range paths.Observations[1:] {
				if path.Mode != status.PathMode || path.RelayID != status.ActiveRelayID {
					status.PathMode, status.ActiveRelayID = "unknown", ""
					break
				}
			}
		}
	}
	status.ResourceIDs = slices.Clone(status.ResourceIDs)
	status.ProbeResults = slices.Clone(status.ProbeResults)
	for i := range status.ProbeResults {
		status.ProbeResults[i].RTTSamplesMs = slices.Clone(status.ProbeResults[i].RTTSamplesMs)
	}
	if manager.options.Channels != nil {
		s := manager.options.Channels.Status()
		status.ChannelControls = &s
	}
	status.UptimeSeconds = max(0, int64(manager.now().UTC().Sub(manager.startedAt)/time.Second))
	return status
}

func (manager *Manager) syncConfiguration(ctx context.Context) error {
	message, err := manager.control.Configuration(ctx)
	if err != nil {
		manager.degrade("control_unavailable")
		return fmt.Errorf("poll endpoint configuration: %w", err)
	}
	now := manager.now().UTC()
	if message.SchemaVersion != RuntimeSchemaVersion || message.MessageType != MessageConfiguration || message.ProducerID != "network-control" || message.RuntimeID != manager.options.RuntimeID || message.RuntimeKind != "endpoint" || message.OccurredAt.After(now.Add(manager.options.MaxClockSkew)) || !message.ExpiresAt.After(now) || !message.ExpiresAt.After(message.OccurredAt) {
		manager.degrade("invalid_configuration_message")
		return errors.New("network control returned an invalid endpoint configuration message")
	}
	var desired ConfigurationDesired
	if err := decodeStrict(message.Payload, &desired); err != nil || !message.ExpiresAt.Equal(desired.ValidUntil) {
		manager.degrade("invalid_configuration_payload")
		return errors.New("network control returned an invalid endpoint configuration payload")
	}
	ctx, cancel := context.WithDeadline(ctx, desired.ValidUntil)
	defer cancel()
	if err := manager.rememberConfiguration(desired); err != nil {
		return errors.Join(err, manager.rejectConfiguration(ctx, "configuration_floor_unavailable"))
	}
	if manager.options.Admission != nil {
		if err := manager.options.Admission.Observe(desired.Admission, desired.ValidUntil, message.OccurredAt); err != nil {
			manager.logger.Warn("endpoint admission configuration rejected", "event", "endpoint_admission.configuration.rejected")
		}
	}
	authorizationRevoked := manager.managedConfigurationRevoked(desired)
	if err := validateMihomoConfiguration(desired.Mihomo, desired.WireGuard, false); err != nil {
		return manager.rejectConfiguration(ctx, "unsafe_mihomo_configuration")
	}
	if desired.Mihomo != nil && desired.Mihomo.Protection.PolicyVersion != desired.PolicyVersion {
		return manager.rejectConfiguration(ctx, "mihomo_policy_version_mismatch")
	}
	if desired.Mihomo != nil && desired.Mihomo.Mode == "managed_follow" {
		if desired.Mihomo.DeliveryMode == "mapped_nodes" || desired.Mihomo.DeliveryMode == "gateway" {
			projectionControl, ok := manager.control.(interface {
				MihomoProjection(context.Context, string) (api.NetworkProxyEmployeeProjection, error)
			})
			if !ok {
				return manager.rejectConfiguration(ctx, "projection_unavailable")
			}
			projection, err := projectionControl.MihomoProjection(ctx, desired.Mihomo.ProfileID)
			if err != nil || validateEmployeeProjection(projection, *desired.Mihomo, manager.options.RuntimeID, manager.options.DeviceID, desired.ValidUntil, now) != nil {
				return manager.rejectConfiguration(ctx, "projection_invalid")
			}
			if err := rememberEmployeeProjection(manager.options.ConfigurationStatePath, projection); err != nil {
				return manager.rejectConfiguration(ctx, "projection_floor_rejected")
			}
			desired.Mihomo.Projection = &projection

		} else if desired.Mihomo.DeliveryMode == "direct_subscription" && desired.Mihomo.BundleID != "" {
			control, ok := manager.control.(interface {
				MihomoDirectProjection(context.Context, string) (api.NetworkProxyDirectProjection, error)
			})
			if !ok {
				return manager.rejectConfiguration(ctx, "direct_projection_unavailable")
			}
			projection, err := control.MihomoDirectProjection(ctx, desired.Mihomo.ProfileID)
			if err != nil || validateDirectProjection(projection, *desired.Mihomo, manager.options.RuntimeID, desired.ValidUntil, now) != nil {
				return manager.rejectConfiguration(ctx, "direct_projection_invalid")
			}
			if err := rememberEmployeeProjection(manager.options.ConfigurationStatePath, directProjectionTag(projection)); err != nil {
				return manager.rejectConfiguration(ctx, "projection_floor_rejected")
			}
			desired.Mihomo.DirectProjection = &projection
		} else {
			source, sourceErr := manager.control.MihomoSource(ctx, desired.Mihomo.ProfileID)
			if sourceErr != nil || source.ProfileID != desired.Mihomo.ProfileID || source.ProfileRevision != desired.Mihomo.ProfileRevision || desired.Mihomo.SourceType != "" && source.SourceType != desired.Mihomo.SourceType {
				manager.degrade("mihomo_source_unavailable")
				return errors.New("network control returned an invalid mihomo source")
			}
			desired.Mihomo.SourceType = source.SourceType
			desired.Mihomo.SubscriptionURL = source.SubscriptionURL
			desired.Mihomo.ManualNode = source.ManualNode
		}
	}
	manager.applyRuntimeIntervals(desired.RuntimeIntervals)
	configurationBytes, err := endpointEnforcementPayload(desired)
	if err != nil {
		return manager.rejectConfiguration(ctx, "invalid_configuration_payload")
	}
	configurationHash := fmt.Sprintf("sha256:%x", sha256.Sum256(configurationBytes))
	manager.stateMu.RLock()
	currentVersion, appliedVersion, appliedHash := manager.status.ConfigurationVersion, manager.appliedVersion, manager.appliedHash
	manager.stateMu.RUnlock()
	if desired.ConfigurationVersion < currentVersion {
		manager.degrade("stale_configuration")
		return errors.New("network control returned a stale endpoint configuration")
	}
	if desired.ConfigurationVersion == currentVersion && appliedHash != "" && configurationHash != appliedHash {
		return manager.rejectConfiguration(ctx, "configuration_version_reused")
	}
	projectionFingerprint := projectionRenewFingerprint(desired.Mihomo)
	manager.stateMu.RLock()
	sameProjection := projectionFingerprint == manager.appliedProjectionFingerprint
	manager.stateMu.RUnlock()
	policyFingerprint := projectionPolicyFingerprint(desired.Mihomo)

	if desired.ConfigurationVersion == appliedVersion && !sameProjection {
		if renewer, ok := manager.executor.(interface {
			RenewProjection(context.Context, ConfigurationDesired, time.Time) (bool, error)
		}); ok {
			renewed, err := renewer.RenewProjection(ctx, desired, now)
			if err != nil {
				return manager.rejectConfiguration(ctx, "projection_renewal_failed")
			}
			if renewed {
				if manager.deliverProjectionReceipt(ctx, desired, "applied", "") != nil {
					return manager.rejectConfiguration(ctx, "projection_receipt_failed")
				}
				localStopped := manager.proxyLocallyStopped()
				pendingReceipt := manager.projectionReceiptPending()
				manager.stateMu.Lock()
				manager.appliedProjectionFingerprint = projectionFingerprint
				applyLocalProxyStatus(&manager.status, desired, localStopped, pendingReceipt)
				manager.stateMu.Unlock()
				return nil
			}
		}
	}
	if desired.ConfigurationVersion == appliedVersion && sameProjection {
		if verifier, ok := manager.executor.(interface {
			Verify(context.Context, ConfigurationDesired, time.Time) ApplyOutcome
		}); ok {
			outcome := verifier.Verify(ctx, desired, now)
			if outcome.Status != "applied" {
				manager.stateMu.Lock()
				manager.appliedVersion = 0
				manager.stateMu.Unlock()
				manager.degrade(fallback(outcome.ReasonCode, "endpoint_readback_mismatch"))
				report := ConfigurationApplied{ConfigurationVersion: desired.ConfigurationVersion, PolicyVersion: desired.PolicyVersion, Status: outcome.Status, ReadbackHash: outcome.ReadbackHash, ReasonCode: outcome.ReasonCode, VPNConnectivity: outcome.VPNConnectivity}
				return errors.Join(errors.New("endpoint configuration drifted"), manager.control.Report(ctx, report), manager.rejectConfiguration(ctx, "endpoint_readback_mismatch"))
			}
			if outcome.VPNConnectivity != nil {
				report := ConfigurationApplied{ConfigurationVersion: desired.ConfigurationVersion, PolicyVersion: desired.PolicyVersion, Status: outcome.Status, ReadbackHash: outcome.ReadbackHash, VPNConnectivity: outcome.VPNConnectivity}
				if err := manager.control.Report(ctx, report); err != nil {
					return err
				}
			}
		}
		localStopped := manager.proxyLocallyStopped()
		if manager.projectionReceiptPending() {
			if err := manager.deliverProjectionReceipt(ctx, desired, "applied", ""); err != nil {
				return manager.rejectConfiguration(ctx, "projection_receipt_failed")
			}
		}
		pendingReceipt := manager.projectionReceiptPending()
		manager.update(func(status *Status) { applyLocalProxyStatus(status, desired, localStopped, pendingReceipt) })
		return nil
	}
	if authorizationRevoked {
		manager.stateMu.RLock()
		sessionID, oldLeaseIDs := manager.status.SessionID, slices.Clone(manager.leaseIDs)
		manager.stateMu.RUnlock()
		if err := manager.beginVPNCleanup(sessionID, oldLeaseIDs, "authorization_revoked"); err != nil {
			return errors.Join(err, manager.rejectConfiguration(ctx, "authorization_revoked"))
		}
	}
	outcome := manager.executor.Apply(ctx, desired, now)
	report := ConfigurationApplied{ConfigurationVersion: desired.ConfigurationVersion, PolicyVersion: desired.PolicyVersion, Status: outcome.Status, ReadbackHash: outcome.ReadbackHash, ReasonCode: outcome.ReasonCode, VPNConnectivity: outcome.VPNConnectivity}
	if manager.deliverProjectionReceipt(ctx, desired, outcome.Status, outcome.ReasonCode) != nil {
		return manager.rejectConfiguration(ctx, "projection_receipt_failed")
	}

	reportErr := manager.control.Report(ctx, report)
	if outcome.Status != "applied" && outcome.ReasonCode != mihomoLocalStopReason {
		manager.degrade(fallback(outcome.ReasonCode, "endpoint_apply_failed"))
		return errors.Join(fmt.Errorf("endpoint configuration was %s", outcome.Status), reportErr, manager.rejectConfiguration(ctx, "endpoint_apply_failed"))
	}
	var revokeErr error
	if authorizationRevoked {
		manager.stateMu.RLock()
		revoke := LeaseRevoke{SessionID: manager.status.SessionID, LeaseIDs: slices.Clone(manager.leaseIDs), ReasonCode: "authorization_revoked", EffectiveAt: manager.now().UTC()}
		manager.stateMu.RUnlock()
		revokeErr = manager.control.Revoke(ctx, revoke)
		if revokeErr == nil {
			revokeErr = manager.finishVPNCleanup()
		}
	}
	localStopped := manager.proxyLocallyStopped()
	pendingReceipt := manager.projectionReceiptPending()
	manager.stateMu.Lock()
	applyLocalProxyStatus(&manager.status, desired, localStopped, pendingReceipt)
	manager.appliedVersion = desired.ConfigurationVersion
	manager.appliedHash = configurationHash
	manager.appliedProjectionFingerprint = projectionFingerprint
	manager.appliedProjectionPolicyFingerprint = policyFingerprint
	manager.disabled = desired.WireGuard == nil && desired.Mihomo == nil
	if revokeErr == nil {
		manager.leaseIDs = leaseIDs(desired.NetworkLeases, desired.ResourceLeases)
	}
	if revokeErr != nil {
		manager.cleanupReason = "authorization_revoked"
		manager.status.State, manager.status.Diagnostic = StateDegraded, "revocation_pending"
	}
	if authorizationRevoked && revokeErr == nil {
		manager.sessionUntil, manager.nextRenewAt = time.Time{}, time.Time{}
		manager.status.SessionID, manager.status.GatewayID, manager.status.TunnelIP = "", "", ""
		manager.status.ConnectedAt = nil
		manager.status.Phase, manager.status.Diagnostic = "", "authorization_revoked"
	}
	manager.stateMu.Unlock()
	if reportErr != nil {
		manager.degrade("configuration_report_failed")
		return errors.Join(fmt.Errorf("report endpoint configuration: %w", reportErr), revokeErr)
	}
	return revokeErr
}

func (manager *Manager) renew(ctx context.Context, now time.Time) error {
	manager.stateMu.RLock()
	request := LeaseRenewRequest{SessionID: manager.status.SessionID, LeaseIDs: slices.Clone(manager.leaseIDs), ObservedConfigurationVersion: manager.status.ConfigurationVersion}
	manager.stateMu.RUnlock()
	if request.SessionID == "" || request.ObservedConfigurationVersion < 1 || len(request.LeaseIDs) == 0 {
		return errors.New("endpoint session cannot be renewed before a configuration is applied")
	}
	result, err := manager.control.Renew(ctx, request)
	if err != nil {
		return fmt.Errorf("renew endpoint leases: %w", err)
	}
	leaseIDs := leaseIDs(result.NetworkLeases, result.ResourceLeases)
	if result.PolicyVersion < 1 || !result.ValidUntil.After(now) || intersects(request.LeaseIDs, result.RevokedLeaseIDs) || len(leaseIDs) != len(result.NetworkLeases)+len(result.ResourceLeases) || len(leaseIDs) == 0 {
		return errors.Join(errors.New("endpoint network lease was revoked"), manager.rejectConfiguration(ctx, "lease_revoked"))
	}
	manager.stateMu.Lock()
	manager.sessionUntil = result.ValidUntil.UTC()
	manager.nextRenewAt = renewalTime(now, manager.sessionUntil, manager.options.RenewBefore)
	manager.leaseIDs = leaseIDs
	manager.status.PolicyVersion = result.PolicyVersion
	manager.stateMu.Unlock()
	return nil
}

func applyDesiredStatus(status *Status, desired ConfigurationDesired) {
	previousDiagnostic := status.Diagnostic
	status.RoutingFlavor, status.CoexistenceMode = "", ""
	if wg := desired.WireGuard; wg != nil {
		status.RoutingFlavor = fallback(wg.RoutingFlavor, "split")
		status.CoexistenceMode = effectiveVPNCoexistence(wg)
	}
	status.ConfigurationVersion, status.PolicyVersion, status.ValidUntil = desired.ConfigurationVersion, desired.PolicyVersion, desired.ValidUntil.UTC()
	if desired.Mihomo != nil {
		until := desired.ValidUntil
		if p := desired.Mihomo.Projection; p != nil {
			if p.ExpiresAt.Before(until) {
				until = p.ExpiresAt
			}
			if p.Credential.ExpiresAt.Before(until) {
				until = p.Credential.ExpiresAt
			}
		}
		if p := desired.Mihomo.DirectProjection; p != nil && p.ExpiresAt.Before(until) {
			until = p.ExpiresAt
		}
		status.ValidUntil = until
	}

	status.State, status.Diagnostic = StateDisconnected, ""
	status.MihomoMode, status.MihomoProfileID, status.MihomoProfileRevision = "", "", 0
	status.MihomoPolicyVersion = 0
	if desired.Mihomo != nil {
		status.MihomoMode, status.MihomoProfileID, status.MihomoProfileRevision = desired.Mihomo.Mode, desired.Mihomo.ProfileID, desired.Mihomo.ProfileRevision
		if desired.Mihomo.Protection != nil {
			status.MihomoPolicyVersion = desired.Mihomo.Protection.PolicyVersion
		}
	}
	if desired.WireGuard != nil || desired.Mihomo != nil {
		status.State = StateConnected
	}
	if status.ProfileID != "" && desired.WireGuard == nil {
		status.State = StateDisconnected
	}
	if desired.WireGuard != nil && len(desired.WireGuard.Addresses) > 0 {
		status.TunnelIP = desired.WireGuard.Addresses[0]
	}
	if desired.WireGuard == nil && status.SessionID == "" && recoverableVPNFailure(previousDiagnostic) {
		// Keep the failure observable after cleanup while the UI requests a
		// fresh authorized intent. A proxy-only config is not VPN recovery.
		status.State, status.Diagnostic = StateDegraded, previousDiagnostic
	}
}

func recoverableVPNFailure(reason string) bool {
	return reason == "vpn_tunnel_unhealthy" || reason == "endpoint_readback_mismatch" || reason == "endpoint_apply_failed"
}

func (manager *Manager) update(change func(*Status)) {
	manager.stateMu.Lock()
	change(&manager.status)
	manager.stateMu.Unlock()
}

func (manager *Manager) rejectConfiguration(ctx context.Context, reason string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	_, err := manager.disconnectLocked(cleanupCtx, reason)
	manager.degrade(reason)
	return errors.Join(errors.New(reason), err)
}

func (manager *Manager) degrade(reason string) {
	manager.update(func(status *Status) { status.State, status.Diagnostic = StateDegraded, reason })
}

func renewalTime(now, validUntil time.Time, before time.Duration) time.Time {
	remaining := validUntil.Sub(now)
	if remaining <= 0 {
		return now
	}
	lead := min(before, remaining/3)
	return validUntil.Add(-lead)
}

func leaseIDs(networkLeases []NetworkLease, resourceLeases []ResourceLease) []string {
	ids := make([]string, 0, len(networkLeases)+len(resourceLeases))
	for _, lease := range networkLeases {
		if identifierPattern.MatchString(lease.ID) {
			ids = append(ids, lease.ID)
		}
	}
	for _, lease := range resourceLeases {
		if identifierPattern.MatchString(lease.ID) {
			ids = append(ids, lease.ID)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func validConnectScope(mode string, resourceIDs []string, accessGrantID, accessGrantToken string) bool {
	if len(resourceIDs) > 256 || !allIdentifiers(resourceIDs) {
		return false
	}
	switch mode {
	case "external_vpn":
		return len(resourceIDs) == 0 && accessGrantID == "" && accessGrantToken == ""
	case "internal_ztna", "external_vpn_ztna", "external_direct_ztna":
		decoded, err := base64.RawURLEncoding.DecodeString(accessGrantToken)
		return len(resourceIDs) > 0 && identifierPattern.MatchString(accessGrantID) && err == nil && len(decoded) == 32
	default:
		return false
	}
}

func validLeaseShape(mode string, networkLeases, resourceLeases int) bool {
	if networkLeases > 256 || resourceLeases > 512 {
		return false
	}
	switch mode {
	case "external_vpn":
		return networkLeases > 0 && resourceLeases == 0
	case "external_vpn_ztna":
		return networkLeases > 0 && resourceLeases > 0
	case "internal_ztna", "external_direct_ztna":
		return networkLeases == 0 && resourceLeases > 0
	default:
		return false
	}
}

func intersects(left, right []string) bool {
	for _, item := range left {
		if slices.Contains(right, item) {
			return true
		}
	}
	return false
}

func decodeStrict(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("JSON contains trailing data")
		}
		return err
	}
	return nil
}

func randomID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16])
}

func fallback(value, fallbackValue string) string {
	if value == "" {
		return fallbackValue
	}
	return value
}

func projectionRenewFingerprint(c *MihomoConfiguration) string {
	if c == nil {
		return ""
	}
	var data any
	if c.Projection != nil {
		data = c.Projection
	} else if c.DirectProjection != nil {
		data = c.DirectProjection
	} else {
		return ""
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return "invalid"
	}
	defer clear(raw)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}
