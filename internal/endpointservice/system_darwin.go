//go:build darwin

package endpointservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/route"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The service owns the TUN descriptor; closing it removes its interface and routes.
type DarwinSystem struct {
	mu                      sync.Mutex
	device                  *device.Device
	name                    string
	dns                     *darwinDNS
	expected                *TunnelPlan
	peerEndpoint            netip.AddrPort
	nativeDNSDelegate       *darwinWGDNSEpoch
	nativeDNSReadback       func(context.Context) (TunnelReadback, error)
	nativeDNSInterfaces     func() ([]nativeInterface, error)
	nativeDNSAbsent         func(nativeChange) (bool, error)
	nativeDNSVerifyEndpoint func(context.Context, string, netip.AddrPort) bool
}

func NewDarwinSystem() (*DarwinSystem, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("macOS VPN requires the privileged network service")
	}
	return &DarwinSystem{}, nil
}

func (s *DarwinSystem) Apply(ctx context.Context, plan TunnelPlan) (result error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := s.disable(); err != nil {
		return err
	}
	routes, err := darwinRoutes()
	if err != nil {
		return err
	}
	for _, existing := range routes {
		if existing.prefix.Bits() == 0 {
			continue
		}
		for _, raw := range append(slices.Clone(plan.Routes), plan.Addresses...) {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return err
			}
			if vpnNativeRouteConflict(p, existing.prefix, plan.globalDefaults) {
				return fmt.Errorf("route %s conflicts with the requested Soha tunnel", existing.prefix)
			}
		}
	}
	peers, err := resolveTunnelPeers(ctx, plan)
	if err != nil {
		return err
	}
	private, err := wgtypes.ParseKey(plan.PrivateKey)
	if err != nil {
		return err
	}
	defer clear(private[:])
	adapter, err := tun.CreateTUN("utun", plan.MTU)
	if err != nil {
		return fmt.Errorf("create macOS VPN interface: %w", err)
	}
	s.name, err = adapter.Name()
	if err != nil {
		_ = adapter.Close()
		return err
	}
	s.device = device.NewDevice(adapter, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer func() {
		if result != nil {
			result = errors.Join(result, s.disable())
		}
	}()
	expected := cloneTunnelPlan(plan)
	expected.PrivateKey = ""
	s.expected = &expected
	if len(peers) == 1 {
		s.peerEndpoint = netip.MustParseAddrPort(peers[0].Endpoint)
	}
	var config bytes.Buffer
	fmt.Fprintf(&config, "private_key=%x\nreplace_peers=true\n", private[:])
	for _, peer := range peers {
		if err := writeNativePeer(&config, peer); err != nil {
			return err
		}
	}
	raw := config.Bytes()
	defer clear(raw)
	if err := s.device.IpcSetOperation(&config); err != nil {
		return errors.New("configure macOS WireGuard device failed")
	}
	addresses := make([]string, 0, len(plan.Addresses))
	for _, prefix := range plan.Addresses {
		address := netip.MustParsePrefix(prefix).Addr().String()
		addresses = append(addresses, address)
		args := []string{s.name, "inet", address, address, "netmask", "255.255.255.255", "alias"}
		if strings.Contains(address, ":") {
			args = []string{s.name, "inet6", address, "prefixlen", "128", "alias"}
		}
		if err := nativeCommand(ctx, "/sbin/ifconfig", args...); err != nil {
			return err
		}
	}
	if err := nativeCommand(ctx, "/sbin/ifconfig", s.name, "up"); err != nil {
		return err
	}
	for _, prefix := range plan.Routes {
		args := []string{"-n", "add", "-net", prefix, "-interface", s.name}
		if strings.Contains(prefix, ":") {
			args = []string{"-n", "add", "-inet6", "-net", prefix, "-interface", s.name}
		}
		if err := nativeCommand(ctx, "/sbin/route", args...); err != nil {
			return err
		}
	}
	if len(plan.DNSServers) > 0 {
		s.dns, err = openDarwinDNS(s.name, addresses, plan.DNSServers)
		if err != nil {
			return err
		}
	}
	if err := s.device.Up(); err != nil {
		return err
	}
	for _, peer := range peers {
		key, _ := wgtypes.ParseKey(peer.PublicKey)
		if p := s.device.LookupPeer(device.NoisePublicKey(key)); p != nil {
			p.SendKeepalive()
		}
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		readback, err := s.readback(ctx)
		if err == nil && reflect.DeepEqual(readback, plan.Readback()) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("macOS WireGuard handshake or system state did not converge before the deadline")
		case <-ticker.C:
		}
	}
}

func nativeCommand(ctx context.Context, path string, args ...string) error {
	if err := exec.CommandContext(ctx, path, args...).Run(); err != nil {
		return fmt.Errorf("%s failed: %w", path, err)
	}
	return nil
}

func (s *DarwinSystem) Readback(ctx context.Context) (TunnelReadback, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readback(ctx)
}

func (s *DarwinSystem) TunnelInterface(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.readback(ctx)
	if err != nil || s.expected == nil || !darwinWGReadbackMatches(state, s.expected.Readback(), s.nativeDNSDelegate) {
		return "", errors.New("macOS VPN interface is not verified")
	}
	return s.name, nil
}
func (s *DarwinSystem) readback(ctx context.Context) (TunnelReadback, error) {
	if s.device == nil {
		if s.dns != nil || s.name != "" {
			return TunnelReadback{}, errors.New("VPN cleanup is incomplete")
		}
		return TunnelReadback{}, nil
	}
	if s.expected == nil {
		return TunnelReadback{}, errors.New("macOS WireGuard grant unavailable")
	}
	state, _, err := readNativePeers(s.device, s.expected.managedPaths)
	if err != nil {
		return TunnelReadback{}, err
	}
	pin := ""
	if s.nativeDNSDelegate != nil && !s.expected.managedPaths && len(state.Peers) == 1 {
		pin = s.peerEndpoint.String()
	}
	state, err = matchNativePeers(ctx, state, *s.expected, pin)
	if err != nil {
		return TunnelReadback{}, err
	}
	if len(state.Peers) == 1 {
		s.peerEndpoint = netip.MustParseAddrPort(state.Peers[0].Endpoint)
	}
	state = declaredNativePeers(state, s.expected)
	adapter, err := net.InterfaceByName(s.name)
	if err != nil || adapter.Flags&net.FlagUp == 0 {
		return TunnelReadback{}, errors.New("macOS VPN interface is not operational")
	}
	state.MTU = adapter.MTU
	state.Addresses, err = interfaceIPAddresses(adapter)
	if err != nil {
		return TunnelReadback{}, err
	}
	_, expectedRoutes := s.expected.effectiveRoutes()
	table, err := darwinRoutes()
	if err != nil {
		return TunnelReadback{}, err
	}
	actual := []netip.Prefix{}
	for _, entry := range table {
		if entry.index == adapter.Index {
			actual = append(actual, entry.prefix)
		} else if entry.prefix.Bits() > 0 {
			for _, raw := range expectedRoutes {
				if vpnNativeRouteConflict(netip.MustParsePrefix(raw), entry.prefix, s.expected.globalDefaults) {
					return TunnelReadback{}, errors.New("another interface now overlaps the Soha tunnel")
				}
			}
		}
	}
	if err := verifyRouteSet(actual, expectedRoutes, state.Addresses); err != nil {
		return TunnelReadback{}, err
	}
	state.Routes = expectedRoutes
	state.DNSServers = []string{}
	if len(s.expected.DNSServers) > 0 {
		servers, readErr := s.dns.currentServers()
		if readErr != nil || !s.dns.matches() {
			return TunnelReadback{}, errors.New("macOS VPN DNS settings changed")
		}
		state.DNSServers = servers
	}
	if !darwinWGReadbackMatches(state, s.expected.Readback(), s.nativeDNSDelegate) {
		return TunnelReadback{}, errors.New("macOS VPN grant or DNS delegation changed")
	}
	return state, nil
}

func (s *DarwinSystem) Disable(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disable()
}
func (s *DarwinSystem) disable() error {
	s.nativeDNSDelegate = nil
	s.peerEndpoint = netip.AddrPort{}
	var cleanupErr error
	if s.device != nil {
		s.device.Close()
		s.device = nil
	}
	if s.name != "" {
		if _, err := net.InterfaceByName(s.name); err == nil {
			cleanupErr = errors.New("macOS VPN interface still exists after close")
		} else {
			s.name = ""
		}
	}
	if err := s.dns.close(); err != nil {
		return errors.Join(cleanupErr, err)
	}
	s.dns = nil
	s.expected = nil
	return cleanupErr
}
func (s *DarwinSystem) CheckVPNHealth(ctx context.Context) error {
	_, err := s.Readback(ctx)
	return err
}

type darwinRoute struct {
	index  int
	prefix netip.Prefix
}

func darwinRoutes() ([]darwinRoute, error) {
	result := []darwinRoute{}
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
		if err != nil {
			return nil, err
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
		if err != nil {
			return nil, err
		}
		for _, message := range messages {
			m, ok := message.(*route.RouteMessage)
			if !ok {
				continue
			}
			p, ok := darwinRoutePrefix(m)
			if ok {
				result = append(result, darwinRoute{m.Index, p})
			}
		}
	}
	return result, nil
}
func darwinRoutePrefix(m *route.RouteMessage) (netip.Prefix, bool) {
	if len(m.Addrs) <= syscall.RTAX_DST {
		return netip.Prefix{}, false
	}
	var address netip.Addr
	var mask net.IPMask
	switch dst := m.Addrs[syscall.RTAX_DST].(type) {
	case *route.Inet4Addr:
		address = netip.AddrFrom4(dst.IP)
		if len(m.Addrs) > syscall.RTAX_NETMASK {
			if v, ok := m.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
				mask = net.IPMask(v.IP[:])
			}
		}
	case *route.Inet6Addr:
		address = netip.AddrFrom16(dst.IP)
		if len(m.Addrs) > syscall.RTAX_NETMASK {
			if v, ok := m.Addrs[syscall.RTAX_NETMASK].(*route.Inet6Addr); ok {
				mask = net.IPMask(v.IP[:])
			}
		}
	default:
		return netip.Prefix{}, false
	}
	bits := address.BitLen()
	if m.Flags&syscall.RTF_HOST == 0 {
		var total int
		bits, total = mask.Size()
		if total != address.BitLen() {
			return netip.Prefix{}, false
		}
	}
	if bits > 0 && !address.IsGlobalUnicast() && !address.IsUnspecified() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, bits).Masked(), true
}

func parseDarwinWireGuard(raw []byte, now time.Time) (TunnelReadback, error) {
	state, _, err := inspectNativeWireGuard(raw, now, false)
	return state, err
}

// The original grant is immutable; actual delegated DNS is returned to every caller.
type darwinWGDNSEpoch struct {
	change   nativeChange
	grant    TunnelReadback
	owner    nativeOwner
	restored bool
}

func darwinWGReadbackMatches(actual, grant TunnelReadback, epoch *darwinWGDNSEpoch) bool {
	expected := grant
	if epoch != nil {
		if !reflect.DeepEqual(grant.staticReadback(), epoch.grant.staticReadback()) || epoch.change.After.DNS == nil {
			return false
		}
		if !epoch.restored {
			expected.DNSServers = make([]string, 0, len(epoch.change.After.DNS.Servers))
			for _, server := range epoch.change.After.DNS.Servers {
				expected.DNSServers = append(expected.DNSServers, server.String())
			}
		}
	}
	return reflect.DeepEqual(normalizeTunnelReadback(actual), normalizeTunnelReadback(expected))
}

// Test hooks replace only the native handle operations, never the grant checks.
type darwinDNSCalls struct {
	read    func() ([]string, error)
	cas     func([]string, []string) (string, error)
	matches func() bool
}

func (s *DarwinSystem) verifyDarwinPeer(ctx context.Context, endpoint netip.AddrPort) bool {
	if ctx.Err() != nil || s.expected == nil || !endpoint.IsValid() {
		return false
	}
	if s.nativeDNSDelegate != nil {
		return reflect.DeepEqual(s.nativeDNSDelegate.grant.staticReadback(), s.expected.Readback().staticReadback()) && s.peerEndpoint.IsValid() && endpoint == s.peerEndpoint
	}
	verified := false
	if s.nativeDNSVerifyEndpoint != nil {
		verified = s.nativeDNSVerifyEndpoint(ctx, s.expected.Peer.Endpoint, endpoint)
	} else {
		verified = endpointMatches(ctx, s.expected.Peer.Endpoint, net.UDPAddrFromAddrPort(endpoint))
	}
	if verified {
		s.peerEndpoint = endpoint
	}
	return verified
}

func (s *DarwinSystem) NativePeerEndpoint(ctx context.Context, session nativeSession) (netip.AddrPort, error) {
	if session == nil {
		return netip.AddrPort{}, errors.New("macOS native WG peer session is absent")
	}
	if err := session.Validate(ctx, false); err != nil {
		return netip.AddrPort{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The same full readback updates/verifies the numeric pin without changing the hostname ACK.
	state, err := s.wgNativePeerReadback(ctx)
	if err != nil || s.expected == nil || !darwinWGReadbackMatches(state, s.expected.Readback(), s.nativeDNSDelegate) || !s.peerEndpoint.IsValid() {
		return netip.AddrPort{}, errors.New("macOS native WG peer is unverified")
	}
	if err = session.Validate(ctx, false); err != nil {
		return netip.AddrPort{}, err
	}
	return s.peerEndpoint, nil
}
func (s *DarwinSystem) wgNativePeerReadback(ctx context.Context) (TunnelReadback, error) {
	if s.nativeDNSReadback != nil {
		return s.nativeDNSReadback(ctx)
	}
	return s.readback(ctx)
}

func (s *DarwinSystem) SetPathPeer(ctx context.Context, key string, peer *TunnelPeer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.device == nil || s.expected == nil || !s.expected.managedPaths {
		return errors.New("macOS WireGuard path device unavailable")
	}
	var endpoint netip.AddrPort
	if peer != nil {
		var err error
		endpoint, err = resolveTunnelEndpoint(ctx, *s.expected, peer.Endpoint)
		if err != nil {
			return err
		}
	}
	return replaceNativePathPeer(s.device, s.expected, key, peer, endpoint)
}

func (s *DarwinSystem) PathHandshake(ctx context.Context, key, endpoint string) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.device == nil {
		return time.Time{}, errors.New("WireGuard path device unavailable")
	}
	return nativePathHandshake(ctx, s.device, key, endpoint)
}

func (s *DarwinSystem) SetDynamicVPNRoutes(ctx context.Context, routes []dynamicVPNRoute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.device == nil || s.expected == nil {
		return errors.New("macOS dynamic VPN device unavailable")
	}
	return setNativeDynamicRoutes(ctx, s.device, s.expected, routes, func(ctx context.Context, prefix netip.Prefix, add bool) error {
		table, err := darwinRoutes()
		if err != nil {
			return err
		}
		if add && slices.ContainsFunc(table, func(route darwinRoute) bool { return route.prefix == prefix }) {
			return errors.New("dynamic VPN host route conflicts with an existing route")
		}
		action := "delete"
		if add {
			action = "add"
		}
		args := []string{"-n", action}
		if prefix.Addr().Is6() {
			args = append(args, "-inet6")
		}
		args = append(args, "-net", prefix.String(), "-interface", s.name)
		return nativeCommand(ctx, "/sbin/route", args...)
	})
}

func (s *DarwinSystem) PathListenPort() (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return nativePathListenPort(s.device)
}
