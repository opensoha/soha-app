//go:build windows || darwin

package endpointservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func interfaceIPAddresses(adapter *net.Interface) ([]string, error) {
	values, err := adapter.Addrs()
	if err != nil {
		return nil, fmt.Errorf("read WireGuard addresses: %w", err)
	}
	addresses := make([]string, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value.String())
		if err == nil && !prefix.Addr().Is4In6() && prefix.Addr().IsGlobalUnicast() {
			addresses = append(addresses, prefix.Masked().String())
		}
	}
	slices.Sort(addresses)
	return slices.Compact(addresses), nil
}

func vpnNativeRouteConflict(owned, foreign netip.Prefix, defaults []string) bool {
	return owned.Overlaps(foreign) && (foreign.Bits() <= owned.Bits() || !slices.Contains(defaults, owned.String()))
}

func endpointMatches(ctx context.Context, expected string, actual *net.UDPAddr) bool {
	host, portRaw, err := net.SplitHostPort(expected)
	if err != nil || actual == nil {
		return false
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || actual.Port != port {
		return false
	}
	if address, err := netip.ParseAddr(host); err == nil {
		got, ok := netip.AddrFromSlice(actual.IP)
		return ok && address.Unmap() == got.Unmap()
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return false
	}
	actualAddress, ok := netip.AddrFromSlice(actual.IP)
	if !ok {
		return false
	}
	for _, address := range addresses {
		if address.Unmap() == actualAddress.Unmap() {
			return true
		}
	}
	return false
}

func cloneTunnelPlan(plan TunnelPlan) TunnelPlan {
	plan.Addresses = slices.Clone(plan.Addresses)
	plan.Routes = slices.Clone(plan.Routes)
	plan.DNSServers = slices.Clone(plan.DNSServers)
	plan.Peers = cloneTunnelPeers(tunnelPeers(plan.Peer, plan.Peers))
	plan.Peer = singleTunnelPeer(plan.Peers)
	return plan
}

func resolveTunnelPeers(ctx context.Context, plan TunnelPlan) ([]TunnelPeer, error) {
	peers := cloneTunnelPeers(tunnelPeers(plan.Peer, plan.Peers))
	for i := range peers {
		endpoint, err := resolveTunnelEndpoint(ctx, plan, peers[i].Endpoint)
		if err != nil {
			return nil, err
		}
		peers[i].Endpoint = endpoint.String()
	}
	return peers, nil
}

func writeNativePeer(w io.Writer, peer TunnelPeer) error {
	key, err := wgtypes.ParseKey(peer.PublicKey)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "public_key=%x\nendpoint=%s\npersistent_keepalive_interval=%d\nreplace_allowed_ips=true\n", key[:], peer.Endpoint, peer.PersistentKeepaliveSeconds)
	for _, prefix := range peer.AllowedIPs {
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "allowed_ip=%s\n", prefix)
	}
	return err
}

type nativePeerSample struct {
	TunnelPeer
	handshake time.Time
}

var errWireGuardHandshake = errors.New("WireGuard handshake is missing or stale")

func inspectNativeWireGuard(raw []byte, now time.Time, managed bool) (TunnelReadback, []nativePeerSample, error) {
	invalid := errors.New("invalid WireGuard device readback")
	var state TunnelReadback
	var samples []nativePeerSample
	var peer *nativePeerSample
	var seenPSK bool
	var seconds, nanoseconds int64
	seenKeys := map[wgtypes.Key]bool{}
	var stale bool
	finish := func() bool {
		if peer == nil {
			return true
		}
		allowed, err := canonicalRoutePrefixes(peer.AllowedIPs, false, true)
		if err != nil || len(allowed) == 0 || !seenPSK || !validPathEndpoint(peer.Endpoint) {
			return false
		}
		peer.AllowedIPs = allowed
		peer.handshake = time.Unix(seconds, nanoseconds)
		stale = stale || !validVPNHandshake(peer.handshake, now)
		state.Peers = append(state.Peers, peer.TunnelPeer)
		return true
	}
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		field, value, ok := bytes.Cut(line, []byte{'='})
		if !ok {
			continue
		}
		switch string(field) {
		case "private_key", "public_key", "preshared_key":
			var key wgtypes.Key
			if len(value) != 64 {
				return TunnelReadback{}, nil, invalid
			}
			if _, err := hex.Decode(key[:], value); err != nil {
				return TunnelReadback{}, nil, invalid
			}
			switch string(field) {
			case "private_key":
				if state.PublicKey != "" || key == (wgtypes.Key{}) {
					return TunnelReadback{}, nil, invalid
				}
				state.PublicKey = key.PublicKey().String()
			case "public_key":
				if seenKeys[key] || key == (wgtypes.Key{}) || len(samples) == 64 || !finish() {
					return TunnelReadback{}, nil, invalid
				}
				seenKeys[key] = true
				samples = append(samples, nativePeerSample{TunnelPeer: TunnelPeer{PublicKey: key.String()}})
				peer = &samples[len(samples)-1]
				seenPSK, seconds, nanoseconds = false, 0, 0
			case "preshared_key":
				if peer == nil || seenPSK || key != (wgtypes.Key{}) {
					return TunnelReadback{}, nil, invalid
				}
				seenPSK = true
			}
			clear(key[:])
		case "endpoint", "allowed_ip", "persistent_keepalive_interval", "last_handshake_time_sec", "last_handshake_time_nsec":
			if peer == nil {
				return TunnelReadback{}, nil, invalid
			}
			switch string(field) {
			case "endpoint":
				peer.Endpoint = string(value)
			case "allowed_ip":
				peer.AllowedIPs = append(peer.AllowedIPs, string(value))
			default:
				n, err := strconv.ParseInt(string(value), 10, 64)
				if err != nil || n < 0 {
					return TunnelReadback{}, nil, invalid
				}
				switch string(field) {
				case "persistent_keepalive_interval":
					if n > 300 {
						return TunnelReadback{}, nil, invalid
					}
					peer.PersistentKeepaliveSeconds = int(n)
				case "last_handshake_time_sec":
					seconds = n
				case "last_handshake_time_nsec":
					if n >= int64(time.Second) {
						return TunnelReadback{}, nil, invalid
					}
					nanoseconds = n
				}
			}
		}
	}
	if !finish() || state.PublicKey == "" || !managed && len(state.Peers) == 0 {
		return TunnelReadback{}, nil, invalid
	}
	state.Peer = singleTunnelPeer(state.Peers)
	if stale && !managed {
		return state, samples, errWireGuardHandshake
	}
	return state, samples, nil
}

func readNativePeers(dev *device.Device, managed bool) (TunnelReadback, []nativePeerSample, error) {
	var raw bytes.Buffer
	defer func() { clear(raw.Bytes()) }()
	if err := dev.IpcGetOperation(&raw); err != nil {
		return TunnelReadback{}, nil, errors.New("read WireGuard device state failed")
	}
	return inspectNativeWireGuard(raw.Bytes(), time.Now(), managed)
}

func matchNativePeers(ctx context.Context, actual TunnelReadback, plan TunnelPlan, pin string) (TunnelReadback, error) {
	configured, _ := plan.effectiveRoutes()
	if len(actual.Peers) != len(configured) {
		return TunnelReadback{}, errors.New("WireGuard peer count changed")
	}
	actualPeers := make(map[string]TunnelPeer, len(actual.Peers))
	for _, peer := range actual.Peers {
		actualPeers[peer.PublicKey] = peer
	}
	actual.Peers = nil
	for _, wanted := range configured {
		peer, ok := actualPeers[wanted.PublicKey]
		numeric, err := netip.ParseAddrPort(peer.Endpoint)
		if !ok || err != nil || pin != "" && peer.Endpoint != pin ||
			pin == "" && !endpointMatches(ctx, wanted.Endpoint, net.UDPAddrFromAddrPort(numeric)) ||
			!slices.Equal(peer.AllowedIPs, wanted.AllowedIPs) || peer.PersistentKeepaliveSeconds != wanted.PersistentKeepaliveSeconds {
			return TunnelReadback{}, errors.New("WireGuard peer differs from the applied grant")
		}
		actual.Peers = append(actual.Peers, peer)
	}
	actual.Peer = singleTunnelPeer(actual.Peers)
	actual.dynamicRoutes = slices.Clone(plan.dynamicRoutes)
	return actual, nil
}

func declaredNativePeers(actual TunnelReadback, plan *TunnelPlan) TunnelReadback {
	wanted, _ := plan.effectiveRoutes()
	for i, want := range wanted {
		actual.Peers[i].Endpoint = want.Endpoint
	}
	actual.Peer = singleTunnelPeer(actual.Peers)
	return actual
}

func replaceNativePathPeer(dev *device.Device, plan *TunnelPlan, key string, peer *TunnelPeer, endpoint netip.AddrPort) error {
	public, err := wgtypes.ParseKey(key)
	if err != nil {
		return err
	}
	dev.RemovePeer(device.NoisePublicKey(public))
	if peer != nil {
		resolved := *peer
		resolved.Endpoint = endpoint.String()
		resolved.AllowedIPs = slices.Clone(resolved.AllowedIPs)
		for _, route := range plan.dynamicRoutes {
			if plan.dynamicPeer(route.SiteID) == peer.PublicKey {
				resolved.AllowedIPs = append(resolved.AllowedIPs, route.Prefix.String())
			}
		}
		cfg := new(bytes.Buffer)
		if err := writeNativePeer(cfg, resolved); err != nil {
			return err
		}
		if err := dev.IpcSetOperation(cfg); err != nil {
			dev.RemovePeer(device.NoisePublicKey(public))
			return errors.New("update live WireGuard peer failed")
		}
	}
	peers := slices.DeleteFunc(cloneTunnelPeers(tunnelPeers(plan.Peer, plan.Peers)), func(p TunnelPeer) bool { return p.PublicKey == key })
	if peer != nil {
		peers = append(peers, *peer)
		slices.SortFunc(peers, func(a, b TunnelPeer) int { return strings.Compare(a.PublicKey, b.PublicKey) })
		if p := dev.LookupPeer(device.NoisePublicKey(public)); p != nil {
			p.SendKeepalive()
		}
	}
	if len(peers) == 0 {
		peers = nil
	}
	plan.Peers, plan.Peer = peers, singleTunnelPeer(peers)
	return nil
}

func nativePathHandshake(ctx context.Context, dev *device.Device, key, endpoint string) (time.Time, error) {
	_, peers, err := readNativePeers(dev, true)
	if err != nil {
		return time.Time{}, err
	}
	for _, p := range peers {
		if p.PublicKey == key {
			got, err := netip.ParseAddrPort(p.Endpoint)
			if err == nil && endpointMatches(ctx, endpoint, net.UDPAddrFromAddrPort(got)) {
				return p.handshake, nil
			}
		}
	}
	return time.Time{}, errors.New("WireGuard path endpoint has not been authenticated")
}

func setNativeDynamicRoutes(ctx context.Context, dev *device.Device, plan *TunnelPlan, routes []dynamicVPNRoute,
	change func(context.Context, netip.Prefix, bool) error) error {
	old := plan.dynamicRoutes
	updated := *plan
	updated.dynamicRoutes = slices.Clone(routes)
	active, _ := updated.effectiveRoutes()
	for _, route := range routes {
		if route.Prefix.Bits() != route.Prefix.Addr().BitLen() || !route.Prefix.Addr().IsGlobalUnicast() ||
			prefixWithinAny(route.Prefix, plan.Routes) || updated.dynamicPeer(route.SiteID) == "" {
			return errors.New("dynamic route has no matching WireGuard site")
		}
		if !slices.ContainsFunc(active, func(p TunnelPeer) bool { return p.PublicKey == updated.dynamicPeer(route.SiteID) }) &&
			!slices.ContainsFunc(old, func(existing dynamicVPNRoute) bool { return existing.Prefix == route.Prefix }) {
			return errors.New("dynamic route peer is disconnected")
		}
	}
	var add, remove []netip.Prefix
	for _, r := range routes {
		if !slices.ContainsFunc(old, func(other dynamicVPNRoute) bool { return r.Prefix == other.Prefix }) {
			add = append(add, r.Prefix)
		}
	}
	for _, r := range old {
		if !slices.ContainsFunc(routes, func(other dynamicVPNRoute) bool { return r.Prefix == other.Prefix }) {
			remove = append(remove, r.Prefix)
		}
	}
	applyAllowed := func(plan TunnelPlan) error {
		peers, _ := plan.effectiveRoutes()
		var cfg bytes.Buffer
		for _, p := range peers {
			key, err := wgtypes.ParseKey(p.PublicKey)
			if err != nil {
				return err
			}
			fmt.Fprintf(&cfg, "public_key=%x\nupdate_only=true\nreplace_allowed_ips=true\n", key[:])
			for _, raw := range p.AllowedIPs {
				fmt.Fprintf(&cfg, "allowed_ip=%s\n", raw)
			}
		}
		if cfg.Len() == 0 {
			return nil
		}
		return dev.IpcSetOperation(&cfg)
	}
	var undo []func(context.Context) error
	rollback := func(cause error) error {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, revert := range slices.Backward(undo) {
			cause = errors.Join(cause, revert(cleanup))
		}
		return errors.Join(cause, applyAllowed(*plan))
	}
	if err := applyAllowed(updated); err != nil {
		return rollback(err)
	}
	for _, p := range add {
		if err := change(ctx, p, true); err != nil {
			return rollback(err)
		}
		undo = append(undo, func(ctx context.Context) error { return change(ctx, p, false) })
	}
	for _, p := range remove {
		if err := change(ctx, p, false); err != nil {
			return rollback(err)
		}
		undo = append(undo, func(ctx context.Context) error { return change(ctx, p, true) })
	}
	plan.dynamicRoutes = updated.dynamicRoutes
	return nil
}

func nativePathListenPort(dev *device.Device) (uint16, error) {
	if dev == nil {
		return 0, errors.New("WireGuard path device unavailable")
	}
	var raw bytes.Buffer
	defer func() { clear(raw.Bytes()) }()
	if err := dev.IpcGetOperation(&raw); err != nil {
		return 0, err
	}
	for line := range bytes.SplitSeq(raw.Bytes(), []byte{'\n'}) {
		if value, ok := bytes.CutPrefix(line, []byte("listen_port=")); ok {
			port, err := strconv.ParseUint(string(value), 10, 16)
			if err == nil && port != 0 {
				return uint16(port), nil
			}
		}
	}
	return 0, errors.New("WireGuard listener is unavailable")
}
