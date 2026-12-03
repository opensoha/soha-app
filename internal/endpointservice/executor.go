package endpointservice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const endpointInterfaceName = "soha0"

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type TunnelPeer struct {
	PublicKey                  string   `json:"publicKey"`
	Endpoint                   string   `json:"endpoint"`
	AllowedIPs                 []string `json:"allowedIPs"`
	PersistentKeepaliveSeconds int      `json:"persistentKeepaliveSeconds"`
}

type TunnelPlan struct {
	managedPaths   bool
	globalRoutes   bool
	globalDefaults []string
	dynamicRoutes  []dynamicVPNRoute
	dynamicOwners  map[string]string
	PrivateKey     string       `json:"-"`
	PublicKey      string       `json:"publicKey"`
	Addresses      []string     `json:"addresses"`
	MTU            int          `json:"mtu"`
	Peer           TunnelPeer   `json:"peer"`
	Peers          []TunnelPeer `json:"peers,omitempty"`
	Routes         []string     `json:"routes"`
	DNSServers     []string     `json:"dnsServers"`
}

type TunnelReadback struct {
	dynamicRoutes []dynamicVPNRoute
	PublicKey     string       `json:"publicKey,omitempty"`
	Addresses     []string     `json:"addresses,omitempty"`
	MTU           int          `json:"mtu,omitempty"`
	Peer          TunnelPeer   `json:"peer,omitempty"`
	Peers         []TunnelPeer `json:"peers,omitempty"`
	Routes        []string     `json:"routes,omitempty"`
	DNSServers    []string     `json:"dnsServers,omitempty"`
}

func (plan TunnelPlan) Readback() TunnelReadback {
	peers, routes := plan.effectiveRoutes()
	return TunnelReadback{dynamicRoutes: slices.Clone(plan.dynamicRoutes), PublicKey: plan.PublicKey, Addresses: slices.Clone(plan.Addresses), MTU: plan.MTU, Peer: singleTunnelPeer(peers), Peers: peers, Routes: routes, DNSServers: slices.Clone(plan.DNSServers)}
}

func (plan TunnelPlan) effectiveRoutes() ([]TunnelPeer, []string) {
	peers := cloneTunnelPeers(tunnelPeers(plan.Peer, plan.Peers))
	routes := slices.Clone(plan.Routes)
	if len(plan.dynamicRoutes) == 0 {
		return peers, routes
	}
	for _, route := range plan.dynamicRoutes {
		routes = append(routes, route.Prefix.String())
		for i := range peers {
			if peers[i].PublicKey == plan.dynamicPeer(route.SiteID) {
				peers[i].AllowedIPs = append(peers[i].AllowedIPs, route.Prefix.String())
				slices.Sort(peers[i].AllowedIPs)
			}
		}
	}
	slices.Sort(routes)
	return peers, routes
}

func (plan TunnelPlan) dynamicPeer(site string) string {
	if key := plan.dynamicOwners[site]; key != "" {
		return key
	}
	return plan.dynamicOwners[""]
}

func (r TunnelReadback) staticReadback() TunnelReadback {
	if len(r.dynamicRoutes) == 0 {
		r.dynamicRoutes = nil
		return r
	}
	remove := func(raw string) bool {
		return slices.ContainsFunc(r.dynamicRoutes, func(route dynamicVPNRoute) bool { return raw == route.Prefix.String() })
	}
	r.Routes = slices.DeleteFunc(slices.Clone(r.Routes), remove)
	r.Peers = cloneTunnelPeers(tunnelPeers(r.Peer, r.Peers))
	for i := range r.Peers {
		r.Peers[i].AllowedIPs = slices.DeleteFunc(r.Peers[i].AllowedIPs, remove)
	}
	r.Peer = singleTunnelPeer(r.Peers)
	r.dynamicRoutes = nil
	return r
}

func dynamicPeerOwners(wg *WireGuardConfiguration, peers []TunnelPeer) map[string]string {
	owners := make(map[string]string)
	if len(peers) == 1 {
		owners[""] = peers[0].PublicKey
	}
	for _, m := range wg.SubnetMappings {
		for _, p := range peers {
			if slices.Contains(p.AllowedIPs, m.VirtualCIDR) {
				if key, ok := owners[m.SiteID]; ok && key != p.PublicKey {
					owners[m.SiteID] = "-"
				} else {
					owners[m.SiteID] = p.PublicKey
				}
			}
		}
	}
	return owners
}

func tunnelPeers(peer TunnelPeer, peers []TunnelPeer) []TunnelPeer {
	if len(peers) == 0 && (peer.PublicKey != "" || peer.Endpoint != "" || len(peer.AllowedIPs) > 0 || peer.PersistentKeepaliveSeconds != 0) {
		return []TunnelPeer{peer}
	}
	return peers
}

func singleTunnelPeer(peers []TunnelPeer) TunnelPeer {
	if len(peers) == 1 {
		return peers[0]
	}
	return TunnelPeer{}
}

func cloneTunnelPeers(peers []TunnelPeer) []TunnelPeer {
	result := slices.Clone(peers)
	for i := range result {
		result[i].AllowedIPs = slices.Clone(result[i].AllowedIPs)
	}
	return result
}

func (readback TunnelReadback) withSinglePeerEndpoint(endpoint string) TunnelReadback {
	readback.Peer.Endpoint = endpoint
	if len(readback.Peers) == 1 {
		readback.Peers = slices.Clone(readback.Peers)
		readback.Peers[0].Endpoint = endpoint
	}
	return readback
}

func normalizeTunnelReadback(readback TunnelReadback) TunnelReadback {
	readback.Peers = tunnelPeers(readback.Peer, readback.Peers)
	readback.Peer = singleTunnelPeer(readback.Peers)
	return readback
}

type System interface {
	Apply(context.Context, TunnelPlan) error
	Readback(context.Context) (TunnelReadback, error)
	Disable(context.Context) error
}

type ApplyOutcome struct {
	Status          string
	ReadbackHash    string
	ReasonCode      string
	VPNConnectivity *WireGuardPathReadback
}

type Executor struct {
	nativeDNS  []nativeChange
	mu         sync.Mutex
	privateKey wgtypes.Key
	publicKey  string
	system     System
	previous   *TunnelPlan
	paths      *PeerPathController
	pathEpochs map[string]int64
}

func NewExecutor(privateKey wgtypes.Key, system System) (*Executor, error) {
	if privateKey == (wgtypes.Key{}) || system == nil {
		return nil, errors.New("endpoint executor dependencies are invalid")
	}
	return &Executor{privateKey: privateKey, publicKey: privateKey.PublicKey().String(), system: system}, nil
}

// VPNBinding returns only a verified, live native interface. A configured name
// or an old plan is insufficient evidence for an interface-bound proxy exit.
func (executor *Executor) VPNBinding(ctx context.Context) (string, []string, error) {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	native, ok := executor.system.(interface {
		TunnelInterface(context.Context) (string, error)
	})
	if !ok || executor.previous == nil {
		return "", nil, errors.New("native VPN interface readback is unavailable")
	}
	readback, err := executor.system.Readback(ctx)
	if err != nil || !executor.appliedReadbackMatches(readback, *executor.previous) {
		return "", nil, errors.New("native VPN state changed")
	}
	name, err := native.TunnelInterface(ctx)
	if err != nil || !validVPNInterfaceName(name) {
		return "", nil, errors.New("native VPN interface is unavailable")
	}
	return name, slices.Clone(readback.staticReadback().Routes), nil
}

func validVPNInterfaceName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for _, char := range name {
		if char < 'a' || char > 'z' {
			if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' && char != '-' {
				return false
			}
		}
	}
	return true
}

func (executor *Executor) Apply(ctx context.Context, desired ConfigurationDesired, now time.Time) ApplyOutcome {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	if len(executor.nativeDNS) > 0 {
		return ApplyOutcome{Status: "rejected", ReasonCode: "native_dns_restore_required"}
	}
	if desired.WireGuard == nil {
		if err := executor.disable(ctx); err != nil {
			return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "endpoint_disable_failed"}
		}
		return ApplyOutcome{Status: "applied", ReadbackHash: emptyReadbackHash()}
	}
	plan, err := buildTunnelPlan(desired, executor.privateKey, executor.publicKey, now.UTC())
	if err != nil {
		return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "unsafe_endpoint_configuration"}
	}
	var paths []pathPeer
	var controller *PeerPathController
	if desired.VPNConnectivity != nil {
		system, ok := executor.system.(wireGuardPathSystem)
		if !ok {
			return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "wireguard_path_unavailable"}
		}
		paths, err = pathPeers(desired, plan, now)
		if err != nil || !executor.acceptPathEpochs(paths) {
			return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "unsafe_wireguard_path_configuration"}
		}
		controller = newPeerPathController(system)
		plan.managedPaths = true
	}
	if executor.paths != nil {
		executor.paths.stop()
		executor.paths = nil
		executor.previous = nil // A scoped peer must never be restored from an older configuration.
	}
	if hasVPNRoutingOptions(desired.WireGuard) || desired.VPNConnectivity != nil {
		if err := protectVPNUnderlay(ctx, desired, &plan); err != nil {
			_ = executor.disable(context.WithoutCancel(ctx))
			return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "vpn_underlay_conflict"}
		}
	}
	initial := plan
	if controller != nil {
		controller.openUDP = func(ctx context.Context, relay WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string) (pathBridge, error) {
			target, err := resolveTunnelEndpoint(ctx, plan, relay.UDPAddr)
			if err != nil {
				return nil, err
			}
			relay.UDPAddr = target.String()
			return OpenLocalUDPRelayBridge(ctx, relay, scope, ticket)
		}
		controller.open = func(ctx context.Context, relay WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string) (pathBridge, error) {
			target, err := resolveTunnelEndpoint(ctx, plan, relay.TLSTCPAddr)
			if err != nil {
				return nil, err
			}
			relay.TLSTCPAddr = target.String()
			return OpenLocalRelayBridge(ctx, relay, scope, ticket)
		}
		initial.Peers, initial.Peer = nil, TunnelPeer{}
		for i := range paths {
			for _, peer := range plan.Peers {
				if paths[i].peer.PublicKey == peer.PublicKey {
					paths[i].peer = peer
				}
			}
		}
	}
	if err := executor.system.Apply(ctx, initial); err != nil {
		return executor.recover(ctx, "endpoint_apply_failed")
	}
	readback, err := executor.system.Readback(ctx)
	if err != nil || !executor.nativeReadbackMatches(readback, initial.Readback()) {
		return executor.recover(ctx, "endpoint_readback_mismatch")
	}
	executor.previous = &plan
	if controller != nil {
		controller.start(paths)
		executor.paths = controller
	}
	return ApplyOutcome{Status: "applied", ReadbackHash: readbackHash(readback), VPNConnectivity: executor.pathReadbackLocked()}
}

func (executor *Executor) Verify(ctx context.Context, desired ConfigurationDesired, now time.Time) ApplyOutcome {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	var plan TunnelPlan
	if desired.WireGuard != nil {
		var err error
		plan, err = buildTunnelPlan(desired, executor.privateKey, executor.publicKey, now.UTC())
		if err != nil {
			return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "unsafe_endpoint_configuration"}
		}
		plan.managedPaths = desired.VPNConnectivity != nil
		if plan.globalRoutes && executor.previous != nil {
			plan.Routes, plan.Peers, plan.Peer = executor.previous.Routes, executor.previous.Peers, executor.previous.Peer
		}
	}
	actual, err := executor.system.Readback(ctx)
	if err != nil || !executor.appliedReadbackMatches(actual, plan) {
		return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "endpoint_readback_mismatch", VPNConnectivity: executor.pathReadbackLocked()}
	}
	return ApplyOutcome{Status: "applied", ReadbackHash: readbackHash(actual), VPNConnectivity: executor.pathReadbackLocked()}
}

func (executor *Executor) Disable(ctx context.Context) error {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	return executor.disable(ctx)
}

func (executor *Executor) disable(ctx context.Context) error {
	if len(executor.nativeDNS) > 0 {
		return errors.New("native DNS must be restored before WG disable")
	}
	if executor.paths != nil {
		executor.paths.stop()
		executor.paths = nil
	}
	err := executor.system.Disable(ctx)
	readback, readErr := executor.system.Readback(ctx)
	if readErr == nil && !reflect.DeepEqual(readback, TunnelReadback{}) {
		readErr = errors.New("endpoint tunnel still exists after disable")
	}
	executor.previous = nil
	return errors.Join(err, readErr)
}

func (executor *Executor) recover(ctx context.Context, reason string) ApplyOutcome {
	if executor.previous == nil {
		_ = executor.disable(ctx)
		return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: reason}
	}
	previous := *executor.previous
	if err := executor.system.Apply(ctx, previous); err == nil {
		if readback, readErr := executor.system.Readback(ctx); readErr == nil && executor.nativeReadbackMatches(readback, previous.Readback()) {
			return ApplyOutcome{Status: "rolled-back", ReadbackHash: readbackHash(readback), ReasonCode: reason}
		}
	}
	_ = executor.disable(ctx)
	return ApplyOutcome{Status: "rejected", ReadbackHash: emptyReadbackHash(), ReasonCode: "endpoint_rollback_failed"}
}

func buildTunnelPlan(desired ConfigurationDesired, privateKey wgtypes.Key, publicKey string, now time.Time) (TunnelPlan, error) {
	wg := desired.WireGuard
	if desired.ConfigurationVersion < 1 || desired.PolicyVersion < 1 || !desired.ValidUntil.After(now) || wg.Role != "endpoint" || wg.InterfaceName != endpointInterfaceName || wg.PublicKey != publicKey || wg.FirewallDefault != "deny" || (wg.RoutingMode != "routed" && wg.RoutingMode != "snat") || wg.MTU < 1280 || wg.MTU > 1500 || len(wg.Peers) < 1 || len(wg.Peers) > 64 {
		return TunnelPlan{}, errors.New("invalid endpoint configuration")
	}
	addresses, err := canonicalPrefixes(wg.Addresses, true)
	if err != nil || len(addresses) == 0 || len(addresses) > 8 {
		return TunnelPlan{}, errors.New("invalid endpoint addresses")
	}
	routes, err := canonicalVPNPrefixes(wg.Routes, wg.RoutingFlavor == "global")
	if err != nil || len(routes) == 0 || len(routes) > 256 {
		return TunnelPlan{}, errors.New("invalid endpoint routes")
	}
	if err := validateVPNRouting(wg); err != nil {
		return TunnelPlan{}, err
	}
	peers := make([]TunnelPeer, 0, len(wg.Peers))
	seenRuntime, seenKeys := map[string]bool{}, map[wgtypes.Key]bool{}
	for _, peer := range wg.Peers {
		peerKey, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil || peerKey == (wgtypes.Key{}) || peerKey == privateKey.PublicKey() || seenKeys[peerKey] || !identifierPattern.MatchString(peer.RuntimeID) || seenRuntime[peer.RuntimeID] || peer.PersistentKeepaliveSeconds < 0 || peer.PersistentKeepaliveSeconds > 300 {
			return TunnelPlan{}, errors.New("invalid endpoint peer")
		}
		seenRuntime[peer.RuntimeID], seenKeys[peerKey] = true, true
		endpoint := ""
		if peer.EndpointHost != "" || peer.EndpointPort != 0 {
			if peer.EndpointPort < 1 || peer.EndpointPort > 65535 || !validEndpointHost(peer.EndpointHost) {
				return TunnelPlan{}, errors.New("invalid endpoint peer address")
			}
			endpoint = net.JoinHostPort(peer.EndpointHost, fmt.Sprint(peer.EndpointPort))
		} else if desired.VPNConnectivity == nil {
			return TunnelPlan{}, errors.New("missing endpoint peer address")
		}
		allowed, err := canonicalVPNPrefixes(peer.AllowedIPs, wg.RoutingFlavor == "global")
		if err != nil || len(allowed) == 0 || len(allowed) > 256 {
			return TunnelPlan{}, errors.New("invalid peer AllowedIPs")
		}
		peers = append(peers, TunnelPeer{PublicKey: peer.PublicKey, Endpoint: endpoint, AllowedIPs: allowed, PersistentKeepaliveSeconds: peer.PersistentKeepaliveSeconds})
	}
	routes, peers, err = mappedTunnelRoutes(wg, routes, peers)
	if err != nil {
		return TunnelPlan{}, err
	}
	dnsServers := make([]string, 0, len(wg.DNSServers))
	seenDNS := map[string]struct{}{}
	for _, raw := range wg.DNSServers {
		address, parseErr := netip.ParseAddr(raw)
		if parseErr != nil || address.Is4In6() || !address.IsGlobalUnicast() || address.String() != raw || !prefixWithinAny(netip.PrefixFrom(address, address.BitLen()), routes) {
			return TunnelPlan{}, errors.New("invalid endpoint DNS server")
		}
		if _, exists := seenDNS[raw]; exists {
			return TunnelPlan{}, errors.New("duplicate endpoint DNS server")
		}
		seenDNS[raw] = struct{}{}
		dnsServers = append(dnsServers, raw)
	}
	if len(dnsServers) > 8 || !validVPNRouteAuthorization(wg, addresses, routes, desired, now) {
		return TunnelPlan{}, errors.New("endpoint authorization scope is invalid")
	}
	slices.Sort(dnsServers)
	return TunnelPlan{dynamicOwners: dynamicPeerOwners(wg, peers), globalRoutes: wg.RoutingFlavor == "global" && len(vpnDefaultRoutes(routes)) != 0, globalDefaults: vpnDefaultRoutes(routes), PrivateKey: privateKey.String(), PublicKey: publicKey, Addresses: addresses, MTU: wg.MTU, Peer: singleTunnelPeer(peers), Peers: peers, Routes: routes, DNSServers: dnsServers}, nil
}

func canonicalVPNPrefixes(raw []string, global bool) ([]string, error) {
	if !global {
		return canonicalPrefixes(raw, false)
	}
	var expanded []string
	for _, value := range raw {
		switch value {
		case "0.0.0.0/0":
			expanded = append(expanded, "0.0.0.0/1", "128.0.0.0/1")
		case "::/0":
			expanded = append(expanded, "::/1", "8000::/1")
		default:
			expanded = append(expanded, value)
		}
	}
	return canonicalRoutePrefixes(expanded, false, true)
}

func canonicalPrefixes(raw []string, requireHost bool) ([]string, error) {
	return canonicalRoutePrefixes(raw, requireHost, false)
}

func canonicalRoutePrefixes(raw []string, requireHost, global bool) ([]string, error) {
	result := make([]string, 0, len(raw))
	seen := map[string]struct{}{}
	for _, value := range raw {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Is4In6() || !prefix.Addr().IsGlobalUnicast() && (!global || !prefix.Addr().IsUnspecified()) || prefix.Masked() != prefix || prefix.Bits() == 0 || (requireHost && prefix.Bits() != prefix.Addr().BitLen()) {
			return nil, errors.New("invalid IP split route")
		}
		canonical := prefix.String()
		if canonical != value {
			return nil, errors.New("non-canonical IP split route")
		}
		if _, exists := seen[canonical]; exists {
			return nil, errors.New("duplicate IP split route")
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	slices.Sort(result)
	// ponytail: O(n²) is simpler and exact; the contract caps this list at 256 routes.
	for index, raw := range result {
		left := netip.MustParsePrefix(raw)
		for _, candidate := range result[index+1:] {
			right := netip.MustParsePrefix(candidate)
			if left.Contains(right.Addr()) || right.Contains(left.Addr()) {
				return nil, errors.New("overlapping IP split routes")
			}
		}
	}
	return result, nil
}

func routesCoveredByLeases(routes []string, networkLeases []NetworkLease, resourceLeases []ResourceLease, rules []WireGuardFirewallRule, now time.Time) bool {
	for _, route := range routes {
		prefix := netip.MustParsePrefix(route)
		covered := false
		for _, lease := range networkLeases {
			if !identifierPattern.MatchString(lease.ID) || !lease.ExpiresAt.After(now) {
				continue
			}
			for _, cidr := range lease.CIDRs {
				leasePrefix, err := netip.ParsePrefix(cidr)
				if err == nil && leasePrefix.IsValid() && !leasePrefix.Addr().Is4In6() && leasePrefix.Masked() == leasePrefix && leasePrefix.Bits() <= prefix.Bits() && leasePrefix.Contains(prefix.Addr()) {
					covered = true
				}
			}
		}
		for _, rule := range rules {
			if rule.Effect != "allow" || !resourceLeaseLive(resourceLeases, rule.LeaseID, now) {
				continue
			}
			destination := netip.MustParsePrefix(rule.DestinationCIDR)
			if destination.Bits() <= prefix.Bits() && destination.Contains(prefix.Addr()) {
				covered = true
			}
		}
		if !covered {
			return false
		}
	}
	return len(networkLeases)+len(resourceLeases) > 0
}

func validFirewallRules(rules []WireGuardFirewallRule, addresses []string, networkLeases []NetworkLease, resourceLeases []ResourceLease, routes []string, now time.Time) bool {
	if len(rules) > 4096 {
		return false
	}
	type leaseState struct {
		kind   string
		expiry time.Time
	}
	leases := map[string]leaseState{}
	for _, lease := range networkLeases {
		if !identifierPattern.MatchString(lease.ID) || !lease.ExpiresAt.After(now) {
			return false
		}
		leases[lease.ID] = leaseState{kind: "network", expiry: lease.ExpiresAt}
	}
	for _, lease := range resourceLeases {
		if !identifierPattern.MatchString(lease.ID) || !lease.ExpiresAt.After(now) {
			return false
		}
		if _, exists := leases[lease.ID]; exists {
			return false
		}
		leases[lease.ID] = leaseState{kind: "resource", expiry: lease.ExpiresAt}
	}
	seen := map[string]struct{}{}
	phase := 0 // resource allow, protected deny, broad network allow
	for _, rule := range rules {
		if !identifierPattern.MatchString(rule.ID) || !slices.Contains(addresses, rule.SourceCIDR) || (rule.Effect != "allow" && rule.Effect != "deny") || !slices.Contains([]string{"any", "tcp", "udp", "icmp"}, rule.Protocol) {
			return false
		}
		if _, exists := seen[rule.ID]; exists {
			return false
		}
		seen[rule.ID] = struct{}{}
		destination, err := netip.ParsePrefix(rule.DestinationCIDR)
		if err != nil || destination.Masked() != destination || destination.Bits() == 0 || destination.Addr().Is4In6() || !prefixWithinAny(destination, routes) {
			return false
		}
		if (rule.Protocol == "any" || rule.Protocol == "icmp") && len(rule.Ports) != 0 {
			return false
		}
		if len(rule.Ports) > 64 {
			return false
		}
		seenPorts := map[int]struct{}{}
		for _, port := range rule.Ports {
			if port < 1 || port > 65535 {
				return false
			}
			if _, exists := seenPorts[port]; exists {
				return false
			}
			seenPorts[port] = struct{}{}
		}
		if rule.Effect == "deny" {
			if phase == 2 || rule.LeaseID != "" || rule.ExpiresAt != nil || rule.Protocol != "any" || len(rule.Ports) != 0 {
				return false
			}
			phase = 1
			continue
		}
		lease, exists := leases[rule.LeaseID]
		if !exists || rule.ExpiresAt == nil || !rule.ExpiresAt.After(now) || rule.ExpiresAt.After(lease.expiry) {
			return false
		}
		if lease.kind == "resource" {
			if phase != 0 || !slices.Contains([]string{"any", "tcp", "udp"}, rule.Protocol) || ((rule.Protocol == "tcp" || rule.Protocol == "udp") && len(rule.Ports) == 0) {
				return false
			}
		} else {
			if rule.Protocol != "any" || len(rule.Ports) != 0 {
				return false
			}
			phase = 2
		}
	}
	return true
}

func resourceLeaseLive(leases []ResourceLease, leaseID string, now time.Time) bool {
	for _, lease := range leases {
		if lease.ID == leaseID && identifierPattern.MatchString(lease.ID) && lease.ExpiresAt.After(now) {
			return true
		}
	}
	return false
}

func prefixWithinAny(prefix netip.Prefix, routes []string) bool {
	for _, raw := range routes {
		route := netip.MustParsePrefix(raw)
		if route.Bits() <= prefix.Bits() && route.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func validEndpointHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "\r\n\t /\\[]") {
		return false
	}
	if address := net.ParseIP(host); address != nil {
		return !address.IsUnspecified() && !address.IsMulticast()
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func readbackHash(readback TunnelReadback) string {
	readback = normalizeTunnelReadback(readback)
	if len(readback.Peers) == 1 {
		readback.Peers = nil
	}
	raw, _ := json.Marshal(readback)
	digest := sha256.Sum256(raw)
	return fmt.Sprintf("sha256:%x", digest)
}

func emptyReadbackHash() string { return readbackHash(TunnelReadback{}) }

func (e *Executor) nativeReadback(ctx context.Context) (TunnelReadback, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, err := e.system.Readback(ctx)
	if err != nil {
		return TunnelReadback{}, err
	}
	if e.previous == nil {
		if !reflect.DeepEqual(r, TunnelReadback{}) {
			return TunnelReadback{}, errors.New("unexpected native VPN state")
		}
		return r, nil
	}
	if !e.appliedReadbackMatches(r, *e.previous) {
		return TunnelReadback{}, errors.New("native VPN readback changed")
	}
	return r, nil
}

func (e *Executor) nativeReadbackMatches(actual, grant TunnelReadback) bool {
	expected := grant
	expected.DNSServers = slices.Clone(grant.DNSServers)
	for _, c := range e.nativeDNS {
		if c.After.DNS == nil || !nativeStringsMatchAddresses(nativeDNSFamily(grant.DNSServers, c.Scope.Family), nativeBeforeServers(c)) {
			return false
		}
		kept := []string{}
		for _, v := range expected.DNSServers {
			a, err := netip.ParseAddr(v)
			if err != nil {
				return false
			}
			if c.Scope.Family != 0 && a.Is4() != (c.Scope.Family == 4) {
				kept = append(kept, v)
			}
		}
		for _, a := range c.After.DNS.Servers {
			kept = append(kept, a.String())
		}
		slices.Sort(kept)
		expected.DNSServers = slices.Compact(kept)
	}
	return reflect.DeepEqual(normalizeTunnelReadback(actual), normalizeTunnelReadback(expected))
}
func nativeDNSFamily(servers []string, family uint8) []string {
	values := []string{}
	for _, v := range servers {
		a, err := netip.ParseAddr(v)
		if err == nil && (family == 0 || a.Is4() == (family == 4)) {
			values = append(values, v)
		}
	}
	return values
}
func nativeStringsMatchAddresses(text []string, addresses []netip.Addr) bool {
	if len(text) != len(addresses) {
		return false
	}
	for i, s := range text {
		a, err := netip.ParseAddr(s)
		if err != nil || a != addresses[i] {
			return false
		}
	}
	return true
}
func (e *Executor) prepareNativeDNS(ctx context.Context, s nativeSession, servers []netip.Addr) ([]nativeChange, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.previous == nil || len(e.previous.DNSServers) == 0 {
		return nil, nil
	}
	actual, err := e.system.Readback(ctx)
	if err != nil || !e.appliedReadbackMatches(actual, *e.previous) {
		return nil, errors.New("WG grant changed before native DNS delegation")
	}
	owner, ok := e.system.(nativeWGDNSOwner)
	if !ok {
		return nil, errors.New("WG DNS ownership unavailable")
	}
	changes, err := owner.PrepareNativeDNS(ctx, s, servers)
	if err != nil {
		return nil, err
	}
	if len(changes) == 0 || len(changes) > 2 {
		return nil, errors.New("invalid WG DNS change count")
	}
	seen := map[uint8]bool{}
	for _, c := range changes {
		if seen[c.Scope.Family] || c.Kind != "dns" || !validNativeChange(c) || c.After.DNS == nil || !nativeStringsMatchAddresses(nativeDNSFamily(e.previous.DNSServers, c.Scope.Family), nativeBeforeServers(c)) {
			return nil, errors.New("WG DNS plan does not match original grant")
		}
		seen[c.Scope.Family] = true
		expected := []netip.Addr{}
		for _, a := range servers {
			if c.Scope.Family == 0 || a.Is4() == (c.Scope.Family == 4) {
				expected = append(expected, a)
			}
		}
		if len(expected) == 0 || !reflect.DeepEqual(c.After.DNS.Servers, expected) {
			return nil, errors.New("WG DNS target is not owned loopback")
		}
	}
	return changes, nil
}
func (e *Executor) readNativeDNS(ctx context.Context, s nativeSession, c nativeChange) (nativeValue, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	owner, ok := e.system.(nativeWGDNSOwner)
	if !ok {
		return nativeValue{}, errors.New("WG DNS owner unavailable")
	}
	return owner.ReadNativeDNS(ctx, s, c)
}
func (e *Executor) compareNativeDNS(ctx context.Context, s nativeSession, c nativeChange, restore bool) (nativeReceipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	owner, ok := e.system.(nativeWGDNSOwner)
	if !ok {
		return nativeReceipt{}, errors.New("WG DNS owner unavailable")
	}
	if !restore {
		if e.previous == nil || !nativeStringsMatchAddresses(nativeDNSFamily(e.previous.DNSServers, c.Scope.Family), nativeBeforeServers(c)) {
			return nativeReceipt{}, errors.New("WG DNS grant changed")
		}
		found := false
		for _, v := range e.nativeDNS {
			if v.ID == c.ID {
				found = true
			}
		}
		if !found {
			e.nativeDNS = append(e.nativeDNS, c)
		}
	}
	receipt, err := owner.CompareNativeDNS(ctx, s, c, restore)
	if restore && err == nil && (nativeValuesEqual(receipt.Current, c.Before) || receipt.Outcome == "absent" && !receipt.Current.Present) {
		e.nativeDNS = slices.DeleteFunc(e.nativeDNS, func(v nativeChange) bool { return v.ID == c.ID })
	}
	return receipt, err
}

func nativeBeforeServers(c nativeChange) []netip.Addr {
	if !c.Before.Present || c.Before.DNS == nil {
		return nil
	}
	return c.Before.DNS.Servers
}

func (executor *Executor) PathReadback() *WireGuardPathReadback {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	return executor.pathReadbackLocked()
}

func (executor *Executor) pathReadbackLocked() *WireGuardPathReadback {
	if executor.paths == nil {
		return nil
	}
	return executor.paths.Readback()
}

func (executor *Executor) acceptPathEpochs(peers []pathPeer) bool {
	if executor.pathEpochs == nil {
		executor.pathEpochs = make(map[string]int64)
	}
	for _, peer := range peers {
		s := peer.scope
		if s.PolicyEpoch < executor.pathEpochs[s.DeploymentID+"/"+s.PairID] {
			return false
		}
	}
	for _, peer := range peers {
		s := peer.scope
		executor.pathEpochs[s.DeploymentID+"/"+s.PairID] = s.PolicyEpoch
	}
	return true
}

func (executor *Executor) appliedReadbackMatches(actual TunnelReadback, plan TunnelPlan) bool {
	actual = actual.staticReadback()
	expected := plan.Readback()
	if plan.managedPaths {
		for _, peer := range tunnelPeers(actual.Peer, actual.Peers) {
			if !slices.ContainsFunc(expected.Peers, func(grant TunnelPeer) bool {
				return peer.PublicKey == grant.PublicKey && slices.Equal(peer.AllowedIPs, grant.AllowedIPs)
			}) {
				return false
			}
		}
		expected.Peer, expected.Peers = actual.Peer, actual.Peers
	}
	return executor.nativeReadbackMatches(actual, expected)
}
