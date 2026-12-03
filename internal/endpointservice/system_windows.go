//go:build windows

package endpointservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const wireGuardPollPeriod = 200 * time.Millisecond

// The running service owns the adapter handle and all VPN routes on it.
type WindowsSystem struct {
	executable string
	configPath string

	lifecycle sync.Mutex
	mu        sync.Mutex
	device    *device.Device
	adapter   windowsAdapter
	expected  *TunnelPlan
	nativeDNS winNativeWGState
}

func NewWindowsSystem(executable, configPath string) (*WindowsSystem, error) {
	if !filepath.IsAbs(configPath) || filepath.Base(configPath) != endpointInterfaceName+".conf.dpapi" {
		return nil, errors.New("WireGuard tunnel config path is invalid")
	}
	return &WindowsSystem{executable: executable, configPath: filepath.Clean(configPath)}, nil
}

func (system *WindowsSystem) Apply(ctx context.Context, plan TunnelPlan) (result error) {
	system.lifecycle.Lock()
	defer system.lifecycle.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := system.disableRunning(); err != nil {
		return err
	}
	if err := system.stopLegacyTunnel(ctx); err != nil {
		return err
	}
	if err := rejectWindowsRouteConflicts(plan); err != nil {
		return err
	}
	peers, err := resolveTunnelPeers(ctx, plan)
	if err != nil {
		return err
	}
	private, err := wgtypes.ParseKey(plan.PrivateKey)
	if err != nil {
		return errors.New("invalid WireGuard private key")
	}
	defer clear(private[:])

	system.mu.Lock()
	defer system.mu.Unlock()
	native, adapter, err := system.createWindowsAdapter(plan.MTU)
	if err != nil {
		return err
	}
	system.device = device.NewDevice(native, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	system.adapter = adapter
	expected := cloneTunnelPlan(plan)
	expected.PrivateKey = ""
	system.expected = &expected
	defer func() {
		if result != nil {
			result = errors.Join(result, system.closeDevice())
		}
	}()

	var config bytes.Buffer
	fmt.Fprintf(&config, "private_key=%x\nreplace_peers=true\n", private[:])
	for _, peer := range peers {
		if err := writeNativePeer(&config, peer); err != nil {
			return err
		}
	}
	raw := config.Bytes()
	defer clear(raw)
	if err := system.device.IpcSetOperation(&config); err != nil {
		return errors.New("configure Windows WireGuard device failed")
	}
	if err := adapter.configure(plan); err != nil {
		return err
	}
	if err := system.device.Up(); err != nil {
		return fmt.Errorf("start Windows WireGuard device: %w", err)
	}
	for _, peer := range peers {
		key, _ := wgtypes.ParseKey(peer.PublicKey)
		if p := system.device.LookupPeer(device.NoisePublicKey(key)); p != nil {
			p.SendKeepalive()
		}
	}

	ticker := time.NewTicker(wireGuardPollPeriod)
	defer ticker.Stop()
	for {
		actual, _, readErr := system.readbackWindows(ctx, "", false)
		if readErr != nil && !errors.Is(readErr, errWindowsHandshake) {
			return readErr
		}
		actual = declaredNativePeers(actual, &plan)
		if !reflect.DeepEqual(actual, plan.Readback()) {
			return errors.New("WireGuard interface state differs from the applied configuration")
		}
		if readErr == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(readErr, ctx.Err())
		case <-ticker.C:
		}
	}
}

func resolveWindowsPeer(ctx context.Context, plan TunnelPlan) (netip.AddrPort, error) {
	host, rawPort, err := net.SplitHostPort(plan.Peer.Endpoint)
	if err != nil || !validEndpointHost(host) {
		return netip.AddrPort{}, errors.New("invalid WireGuard endpoint host")
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, errors.New("invalid WireGuard endpoint port")
	}
	var addresses []netip.Addr
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		addresses = []netip.Addr{address}
	} else {
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("resolve WireGuard endpoint: %w", err)
		}
	}
	return selectWindowsPeer(addresses, uint16(port), plan)
}

func selectWindowsPeer(addresses []netip.Addr, port uint16, plan TunnelPlan) (netip.AddrPort, error) {
	prefixes := make([]netip.Prefix, 0, len(plan.Addresses)+len(plan.Routes))
	for _, raw := range append(slices.Clone(plan.Addresses), plan.Routes...) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.AddrPort{}, err
		}
		prefixes = append(prefixes, prefix)
	}
	for _, candidate := range addresses {
		address := candidate.Unmap()
		if (!address.IsGlobalUnicast() && !address.IsLoopback()) || address.Zone() != "" {
			continue
		}
		if !slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(address) }) {
			return netip.AddrPortFrom(address, port), nil
		}
	}
	return netip.AddrPort{}, errors.New("WireGuard endpoint does not resolve to an address outside the Soha tunnel")
}

func (system *WindowsSystem) Readback(ctx context.Context) (TunnelReadback, error) {
	actual, _, err := system.checkedWindowsReadback(ctx, false)
	return actual, err
}

func (system *WindowsSystem) NativePeerEndpoint(ctx context.Context, session nativeSession) (netip.AddrPort, error) {
	if err := winNativeWGSession(session, false, ctx); err != nil {
		return netip.AddrPort{}, err
	}
	return winNativePeerGuard(ctx, session, func() (netip.AddrPort, error) {
		_, peer, err := system.checkedWindowsReadback(ctx, true)
		return peer, err
	})
}

var errWindowsGrantChanged = errors.New("WG grant changed during readback")

func (system *WindowsSystem) checkedWindowsReadback(ctx context.Context, requireGrant bool) (TunnelReadback, netip.AddrPort, error) {
	for range 3 {
		state, peer, err := system.readCurrentWindowsGrant(ctx, requireGrant)
		if !errors.Is(err, errWindowsGrantChanged) {
			return state, peer, err
		}
	}
	return TunnelReadback{}, netip.AddrPort{}, errWindowsGrantChanged
}

func (system *WindowsSystem) readCurrentWindowsGrant(ctx context.Context, requireGrant bool) (TunnelReadback, netip.AddrPort, error) {
	expected := system.nativeExpected()
	if expected == nil {
		if requireGrant {
			return TunnelReadback{}, netip.AddrPort{}, errors.New("no trusted WG grant")
		}
		return TunnelReadback{}, netip.AddrPort{}, nil
	}
	pin, wanted, err := system.nativeDNS.readbackPlan(expected.Readback().staticReadback())
	if expected.managedPaths {
		pin = ""
	}
	if err != nil {
		return TunnelReadback{}, netip.AddrPort{}, err
	}
	system.mu.Lock()
	if system.expected != expected {
		system.mu.Unlock()
		return TunnelReadback{}, netip.AddrPort{}, errWindowsGrantChanged
	}
	actual, iface, err := system.readbackWindows(ctx, pin, pin != "")
	system.mu.Unlock()
	if err != nil {
		return actual, netip.AddrPort{}, err
	}
	var numeric netip.AddrPort
	if requireGrant || pin != "" {
		numeric, err = winNativePeerValue(actual.staticReadback(), wanted, pin)
		if err != nil {
			return actual, netip.AddrPort{}, err
		}
	}
	if pin != "" {
		system.nativeDNS.mu.Lock()
		binding := system.nativeDNS.binding
		valid := binding != nil && !binding.invalid && reflect.DeepEqual(iface, binding.iface) &&
			binding.expected == readbackHash(expected.Readback().staticReadback())
		system.nativeDNS.mu.Unlock()
		if !valid {
			return actual, netip.AddrPort{}, errors.New("delegated WG interface changed")
		}
	}
	actual = declaredNativePeers(actual, expected)
	return actual, numeric, nil
}

var _ nativeWGPeerReader = (*WindowsSystem)(nil)

func (system *WindowsSystem) readbackWindows(ctx context.Context, pin string, needNativeInterface bool) (TunnelReadback, nativeInterface, error) {
	if system.device == nil {
		return TunnelReadback{}, nativeInterface{}, nil
	}
	state, _, handshakeErr := readNativePeers(system.device, system.expected.managedPaths)
	if handshakeErr != nil && !errors.Is(handshakeErr, errWindowsHandshake) {
		return TunnelReadback{}, nativeInterface{}, handshakeErr
	}
	state, err := matchNativePeers(ctx, state, *system.expected, pin)
	if err != nil {
		return TunnelReadback{}, nativeInterface{}, err
	}
	_, state.Routes = system.expected.effectiveRoutes()
	state, iface, err := system.adapter.readback(state, needNativeInterface, system.expected.globalDefaults)
	if err != nil {
		return state, iface, err
	}
	return state, iface, handshakeErr
}

var errWindowsHandshake = errWireGuardHandshake

func parseWindowsWireGuard(raw []byte, now time.Time) (TunnelReadback, error) {
	state, _, err := inspectNativeWireGuard(raw, now, false)
	return state, err
}

func (system *WindowsSystem) TunnelInterface(ctx context.Context) (string, error) {
	state, err := system.Readback(ctx)
	expected := system.nativeExpected()
	if err != nil || expected == nil {
		return "", errors.New("Windows VPN interface is not verified")
	}
	if expected.managedPaths {
		return endpointInterfaceName, nil // The current managed peer set was already verified by Readback.
	}
	_, wanted, planErr := system.nativeDNS.readbackPlan(expected.Readback().staticReadback())
	if planErr != nil || !reflect.DeepEqual(state.staticReadback(), wanted) {
		return "", errors.New("Windows VPN interface is not verified")
	}
	return endpointInterfaceName, nil
}

func (system *WindowsSystem) Disable(ctx context.Context) error {
	system.lifecycle.Lock()
	defer system.lifecycle.Unlock()
	if err := system.disableRunning(); err != nil {
		return err
	}
	return system.stopLegacyTunnel(ctx)
}

func (system *WindowsSystem) disableRunning() error {
	system.nativeDNS.invalidate()
	system.mu.Lock()
	defer system.mu.Unlock()
	return system.closeDevice()
}

func (system *WindowsSystem) closeDevice() error {
	if system.device != nil {
		system.device.Close()
		system.device = nil
		system.expected = nil
	}
	if system.adapter.guid == emptyWindowsGUID {
		return nil
	}
	if err := waitWindowsAdapterGone(system.adapter.guid); err != nil {
		return err
	}
	system.adapter = windowsAdapter{}
	return nil
}

func (system *WindowsSystem) CheckVPNHealth(ctx context.Context) error {
	_, err := system.Readback(ctx)
	return err
}

func (system *WindowsSystem) SetPathPeer(ctx context.Context, key string, peer *TunnelPeer) error {
	system.mu.Lock()
	defer system.mu.Unlock()
	if system.device == nil || system.expected == nil || !system.expected.managedPaths {
		return errors.New("the Windows WireGuard path device is unavailable")
	}
	var endpoint netip.AddrPort
	if peer != nil {
		var err error
		endpoint, err = resolveTunnelEndpoint(ctx, *system.expected, peer.Endpoint)
		if err != nil {
			return err
		}
	}
	updated := *system.expected
	if err := replaceNativePathPeer(system.device, &updated, key, peer, endpoint); err != nil {
		return err
	}
	system.expected = &updated
	return nil
}

func (system *WindowsSystem) PathHandshake(ctx context.Context, key, endpoint string) (time.Time, error) {
	system.mu.Lock()
	defer system.mu.Unlock()
	if system.device == nil {
		return time.Time{}, errors.New("WireGuard path device unavailable")
	}
	return nativePathHandshake(ctx, system.device, key, endpoint)
}

func (system *WindowsSystem) SetDynamicVPNRoutes(ctx context.Context, routes []dynamicVPNRoute) error {
	system.mu.Lock()
	defer system.mu.Unlock()
	if system.device == nil || system.expected == nil {
		return errors.New("the Windows dynamic VPN device is unavailable")
	}
	updated := *system.expected
	err := setNativeDynamicRoutes(ctx, system.device, &updated, routes, func(ctx context.Context, prefix netip.Prefix, add bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		op := "DeleteIpForwardEntry2"
		if add {
			routes, err := windowsRouteTable()
			if err != nil {
				return err
			}
			if slices.Contains(routes, prefix) {
				return errors.New("dynamic VPN host route conflicts with an existing route")
			}
			op = "CreateIpForwardEntry2"
		}
		row := windows.MibIpForwardRow2{InterfaceLuid: uint64(system.adapter.luid), Protocol: 3, ValidLifetime: ^uint32(0), PreferredLifetime: ^uint32(0)}
		row.DestinationPrefix.Prefix = winNativeSockaddr(prefix.Addr())
		row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
		nextHop := netip.IPv6Unspecified()
		if prefix.Addr().Is4() {
			nextHop = netip.IPv4Unspecified()
		}
		row.NextHop = winNativeSockaddr(nextHop)
		return winNativeStatus(op, uintptr(unsafe.Pointer(&row)))
	})
	if err == nil {
		system.expected = &updated
	}
	return err
}

func (s *WindowsSystem) PathListenPort() (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return nativePathListenPort(s.device)
}
