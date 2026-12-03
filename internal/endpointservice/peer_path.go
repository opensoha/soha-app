package endpointservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

type wireGuardPathSystem interface {
	SetPathPeer(context.Context, string, *TunnelPeer) error
	PathHandshake(context.Context, string, string) (time.Time, error)
}

type pathPeer struct {
	peer       TunnelPeer
	scope      WireGuardPathScope
	candidates []string
	relay      WireGuardRelayEndpoint
	ticket     string
	tls        bool
	udp        bool
}

type pathBridge interface {
	Endpoint() string
	Close() error
	Done() <-chan struct{}
}

// PeerPathController owns one worker and one expiry deadline for each scoped peer.
type PeerPathController struct {
	system   wireGuardPathSystem
	open     func(context.Context, WireGuardRelayEndpoint, WireGuardPathScope, string) (pathBridge, error)
	openUDP  func(context.Context, WireGuardRelayEndpoint, WireGuardPathScope, string) (pathBridge, error)
	now      func() time.Time
	probe    time.Duration
	recheck  time.Duration
	cancel   context.CancelFunc
	workers  sync.WaitGroup
	mu       sync.RWMutex
	readback WireGuardPathReadback
}

func pathPeers(desired ConfigurationDesired, plan TunnelPlan, now time.Time) ([]pathPeer, error) {
	path := desired.VPNConnectivity
	if path.Version != WireGuardPathVersion || len(path.Peers) > 64 || len(path.RelayEndpoints) > 64 || len(path.RelayTickets) > 64 {
		return nil, errors.New("invalid WireGuard path plan")
	}
	configured := make(map[string]TunnelPeer, len(plan.Peers))
	for i, p := range desired.WireGuard.Peers {
		configured[p.RuntimeID] = plan.Peers[i]
	}
	result := make([]pathPeer, 0, len(path.Peers))
	seenPair := map[string]bool{}
	for _, grant := range path.Peers {
		s := grant.Scope
		peer, exists := configured[s.PeerRuntimeID]
		if !exists || seenPair[s.PairID] || !identifierPattern.MatchString(s.DeploymentID) ||
			!identifierPattern.MatchString(s.PairID) || s.PolicyEpoch < 1 || s.PolicyEpoch > 1<<53-1 ||
			s.ValidUntil.After(desired.ValidUntil) || !pathLeaseMatches(desired, s) || len(grant.Candidates) > 16 {
			return nil, errors.New("invalid WireGuard peer scope")
		}
		delete(configured, s.PeerRuntimeID)
		seenPair[s.PairID] = true
		p := pathPeer{peer: peer, scope: s, candidates: slices.Clone(grant.Candidates)}
		seenCandidates := map[string]bool{}
		for _, candidate := range p.candidates {
			if !validPathEndpoint(candidate) || seenCandidates[candidate] {
				return nil, errors.New("invalid WireGuard path candidate")
			}
			seenCandidates[candidate] = true
		}
		if peer.Endpoint != "" && !slices.Contains(p.candidates, peer.Endpoint) {
			p.candidates = append(p.candidates, peer.Endpoint)
		}
		if r := grant.Relay; r != nil {
			if !identifierPattern.MatchString(r.RelayID) || !identifierPattern.MatchString(r.TicketRef) || len(r.Transports) < 1 || len(r.Transports) > 2 {
				return nil, errors.New("invalid WireGuard relay grant")
			}
			seen := map[string]bool{}
			for _, transport := range r.Transports {
				if transport != "tls_tcp" && transport != "udp" || seen[transport] {
					return nil, errors.New("invalid WireGuard relay transport")
				}
				seen[transport] = true
			}
			p.relay, p.ticket = path.RelayEndpoints[r.RelayID], path.RelayTickets[r.TicketRef]
			if (p.relay.RelayID != "" && p.relay.RelayID != r.RelayID) || len(p.ticket) > 8192 {
				return nil, errors.New("invalid WireGuard relay material")
			}
			p.tls = seen["tls_tcp"] && p.ticket != "" && p.relay.RelayID == r.RelayID &&
				validPathEndpoint(p.relay.TLSTCPAddr) && validEndpointHost(p.relay.ServerName)
			p.udp = seen["udp"] && p.ticket != "" && p.relay.RelayID == r.RelayID && validPathEndpoint(p.relay.UDPAddr)
		}
		if !s.ValidUntil.After(now) {
			p.candidates, p.tls, p.udp = nil, false, false
		}
		result = append(result, p)
	}
	return result, nil
}

func pathLeaseMatches(d ConfigurationDesired, s WireGuardPathScope) bool {
	if !identifierPattern.MatchString(s.SessionID) || !identifierPattern.MatchString(s.LeaseID) || s.ValidUntil.IsZero() {
		return false
	}
	for _, l := range d.NetworkLeases {
		if l.ID == s.LeaseID && l.SessionID == s.SessionID && !s.ValidUntil.After(l.ExpiresAt) {
			return true
		}
	}
	for _, l := range d.ResourceLeases {
		if l.ID == s.LeaseID && l.SessionID == s.SessionID && !s.ValidUntil.After(l.ExpiresAt) {
			return true
		}
	}
	return false
}

func validPathEndpoint(value string) bool {
	host, raw, err := net.SplitHostPort(value)
	port, portErr := strconv.ParseUint(raw, 10, 16)
	return err == nil && portErr == nil && port != 0 && validEndpointHost(host)
}

func newPeerPathController(system wireGuardPathSystem) *PeerPathController {
	return &PeerPathController{system: system, now: time.Now, probe: 4 * time.Second, recheck: 20 * time.Second,
		open: func(ctx context.Context, endpoint WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string) (pathBridge, error) {
			return OpenLocalRelayBridge(ctx, endpoint, scope, ticket)
		},
		openUDP: func(ctx context.Context, endpoint WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string) (pathBridge, error) {
			return OpenLocalUDPRelayBridge(ctx, endpoint, scope, ticket)
		},
	}
}

func (c *PeerPathController) start(peers []pathPeer) {
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.readback = WireGuardPathReadback{Version: WireGuardPathVersion, Observations: make([]WireGuardPathObservation, len(peers))}
	for i, peer := range peers {
		c.readback.Observations[i] = WireGuardPathObservation{Scope: peer.scope, Mode: "unknown", ObservedAt: c.now().UTC()}
	}
	for i, peer := range peers {
		c.workers.Go(func() { c.run(ctx, i, peer) })
	}
}

func (c *PeerPathController) stop() {
	c.cancel()
	c.workers.Wait()
}

func (c *PeerPathController) Readback() *WireGuardPathReadback {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return &WireGuardPathReadback{Version: c.readback.Version, Observations: slices.Clone(c.readback.Observations)}
}

func (c *PeerPathController) record(index int, mode, relay string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := &c.readback.Observations[index]
	if o.Mode != mode || o.RelayID != relay {
		o.Mode, o.RelayID, o.ObservedAt = mode, relay, c.now().UTC()
	}
}

func (c *PeerPathController) run(parent context.Context, i int, p pathPeer) {
	ctx, cancel := context.WithDeadline(parent, p.scope.ValidUntil)
	defer cancel()
	var bridge pathBridge
	var relayMode string
	defer func() {
		if bridge != nil {
			_ = bridge.Close()
		}
		c.removePeer(p.peer.PublicKey)
		c.record(i, "disconnected", "")
	}()
	ticker := time.NewTicker(c.recheck)
	defer ticker.Stop()
	var direct string
	for ctx.Err() == nil {
		if direct != "" {
			last, err := c.system.PathHandshake(ctx, p.peer.PublicKey, direct)
			if err != nil || !validVPNHandshake(last, c.now()) {
				direct = ""
			}
		}
		if direct == "" {
			for _, candidate := range p.candidates {
				if c.try(ctx, p.peer, candidate) {
					direct = candidate
					c.record(i, "direct", "")
					if bridge != nil {
						_ = bridge.Close()
						bridge = nil
					}
					break
				}
				if ctx.Err() != nil {
					return
				}
			}
			if direct == "" {
				var failedMode string
				if bridge != nil && !c.try(ctx, p.peer, bridge.Endpoint()) {
					_ = bridge.Close()
					bridge = nil
					failedMode = relayMode
				}
				if bridge == nil && p.tls && failedMode != "relay_tls_tcp" {
					bridge = c.tryRelay(ctx, p, c.open)
					relayMode = "relay_tls_tcp"
				}
				if bridge == nil && p.udp && failedMode != "relay_udp" {
					bridge = c.tryRelay(ctx, p, c.openUDP)
					relayMode = "relay_udp"
				}
				if bridge != nil {
					c.record(i, relayMode, p.relay.RelayID)
				}
			}
			if direct == "" && bridge == nil {
				c.removePeer(p.peer.PublicKey)
				c.record(i, "disconnected", "")
			}
		}
		var lost <-chan struct{}
		if bridge != nil {
			lost = bridge.Done()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-lost:
			_ = bridge.Close()
			bridge = nil
		}
	}
}

func (c *PeerPathController) tryRelay(ctx context.Context, p pathPeer, open func(context.Context, WireGuardRelayEndpoint, WireGuardPathScope, string) (pathBridge, error)) pathBridge {
	if ctx.Err() != nil {
		return nil
	}
	dial, stop := context.WithTimeout(ctx, c.probe)
	bridge, err := open(dial, p.relay, p.scope, p.ticket)
	stop()
	if err != nil || bridge == nil {
		return nil
	}
	if local, ok := bridge.(*LocalRelayBridge); ok {
		if native, ok := c.system.(interface{ PathListenPort() (uint16, error) }); ok {
			port, err := native.PathListenPort()
			if err != nil {
				_ = bridge.Close()
				return nil
			}
			local.setWireGuardPort(port)
		}
	}
	if !c.try(ctx, p.peer, bridge.Endpoint()) {
		_ = bridge.Close()
		return nil
	}
	return bridge
}

func (c *PeerPathController) removePeer(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = c.system.SetPathPeer(ctx, key, nil)
}

func (c *PeerPathController) try(ctx context.Context, peer TunnelPeer, endpoint string) bool {
	ctx, cancel := context.WithTimeout(ctx, c.probe)
	defer cancel()
	peer.Endpoint = endpoint
	if peer.PersistentKeepaliveSeconds == 0 {
		peer.PersistentKeepaliveSeconds = 25
	}
	if c.system.SetPathPeer(ctx, peer.PublicKey, &peer) != nil {
		return false
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		last, err := c.system.PathHandshake(ctx, peer.PublicKey, endpoint)
		if err == nil && validVPNHandshake(last, c.now()) {
			return true
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return false
}

func resolveTunnelEndpoint(ctx context.Context, plan TunnelPlan, endpoint string) (netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(endpoint)
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if err != nil || portErr != nil || port == 0 || !validEndpointHost(host) {
		return netip.AddrPort{}, errors.New("invalid WireGuard endpoint")
	}
	var addresses []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addresses = []netip.Addr{ip}
	} else {
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.AddrPort{}, errors.New("could not resolve WireGuard endpoint")
		}
	}
	for _, candidate := range addresses {
		address := candidate.Unmap()
		if address.Zone() != "" || !address.IsGlobalUnicast() && !address.IsLoopback() {
			continue
		}
		if !prefixWithinAny(netip.PrefixFrom(address, address.BitLen()), plan.Addresses) &&
			!prefixWithinAny(netip.PrefixFrom(address, address.BitLen()), plan.Routes) {
			return netip.AddrPortFrom(address, uint16(port)), nil
		}
	}
	return netip.AddrPort{}, errors.New("WireGuard endpoint is covered by tunnel routes")
}
