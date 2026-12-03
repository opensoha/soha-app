package endpointservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPack03VPNMihomoPriorityAndMode(t *testing.T) {
	for _, tc := range []struct {
		name, flavor, preference, coexistence string
		intent, want                          InterceptionIntent
	}{
		{"auto keeps native intent", "split", "", "", InterceptionIntent{TUN: true}, InterceptionIntent{TUN: true}},
		{"routing overrides TUN", "split", "routing", "", InterceptionIntent{TUN: true}, InterceptionIntent{SystemProxy: true}},
		{"TUN overrides routing", "split", "tun", "", InterceptionIntent{SystemProxy: true}, InterceptionIntent{SystemProxy: true, TUN: true}},
		{"global priority suspends TUN", "global", "tun", "vpn_global_priority", InterceptionIntent{TUN: true}, InterceptionIntent{SystemProxy: true}},
		{"split keeps intersection", "split", "tun", "vpn_global_priority", InterceptionIntent{TUN: true}, InterceptionIntent{TUN: true}},
		{"off remains off", "global", "tun", "vpn_global_priority", InterceptionIntent{}, InterceptionIntent{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wg := &WireGuardConfiguration{RoutingFlavor: tc.flavor, CoexistencePolicy: tc.coexistence, InterceptionPreference: tc.preference}
			c := MihomoConfiguration{VPNCoexistence: effectiveVPNCoexistence(wg), VPNInterception: tc.preference}
			if got := vpnInterceptionIntent(tc.intent, c); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
	wg := &WireGuardConfiguration{Addresses: []string{"100.96.0.2/32", "fd00::2/128"}, RoutingFlavor: "split", Peers: []WireGuardPeer{{EndpointHost: "relay.example.test"}},
		SplitDNSRules: []SplitDNSRule{{Kind: "wildcard_domain", Domain: "*.corp.internal", Nameservers: []string{"10.0.0.53"}}}}
	c := managedMihomoConfiguration(9090)
	routes := []string{"10.0.0.0/24", "100.96.1.0/24"}
	c.VPNRoutes = routes
	if err := vpnMihomoConfiguration(&c, ConfigurationDesired{WireGuard: wg}, routes); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.BypassCIDRs, "100.96.1.0/24") || !slices.Contains(c.BypassHosts, "relay.example.test") ||
		!slices.Equal(vpnCorporateNames(c.CorporateDNS), []string{"+.corp.internal"}) {
		t.Fatalf("invalid L0/L1 bypass: %+v", c)
	}
	rules := mihomoRules(c)
	if rules[0].Payload != "relay.example.test" || rules[0].Proxy != mihomoGuardDirectName ||
		rules[1].Payload != "corp.internal" || rules[1].Proxy != mihomoVPNProxyName {
		t.Fatalf("routing priority: %+v", rules)
	}
	excludes := vpnNativeExcludes(c, []netip.Addr{netip.MustParseAddr("192.0.2.10")})
	var output strings.Builder
	writeVPNExcludes(&output, excludes)
	for _, want := range []string{"route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address", "fd00::2/128", "192.0.2.10/32", "100.96.1.0/24"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %s in %s", want, output.String())
		}
	}
}

func TestPack03GlobalDefaultsPreservePhysicalControlPaths(t *testing.T) {
	routes, err := canonicalVPNPrefixes([]string{"0.0.0.0/0", "2001:db8:1::/48"}, true)
	if err != nil {
		t.Fatal(err)
	}
	plan := TunnelPlan{
		Addresses: []string{"100.96.0.2/32"}, Routes: routes, globalRoutes: true, globalDefaults: vpnDefaultRoutes(routes),
		Peers: []TunnelPeer{{PublicKey: "exit-peer", AllowedIPs: slices.Clone(routes)}},
	}
	desired := ConfigurationDesired{
		underlayHosts: []string{"192.0.2.10", "203.0.113.53"},
		VPNConnectivity: &WireGuardPathPlan{
			Peers:          []WireGuardPathGrant{{Relay: &WireGuardPathRelay{RelayID: "relay"}}},
			RelayEndpoints: map[string]WireGuardRelayEndpoint{"relay": {UDPAddr: "192.0.2.90:3478", TLSTCPAddr: "[2001:db8:1::9]:443"}},
		},
	}
	if err := protectVPNUnderlay(t.Context(), desired, &plan); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.10/32", "203.0.113.53/32", "127.0.0.1/32", "198.18.0.1/32", "192.0.2.90/32", "2001:db8:1::9/128"} {
		if prefixWithinAny(netip.MustParsePrefix(ip), plan.Routes) {
			t.Fatalf("protected physical endpoint %s still matches the VPN", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8/32", "2001:db8:1::1/128"} {
		if !prefixWithinAny(netip.MustParsePrefix(ip), plan.Peer.AllowedIPs) {
			t.Fatalf("authorized destination %s is missing", ip)
		}
	}
	if slices.Contains(plan.globalDefaults, "2001:db8:1::/48") {
		t.Fatal("corporate split route was classified as a default")
	}
}

type pack03DynamicSystem struct {
	fakeSystem
	plan          TunnelPlan
	updateStarted chan struct{}
	updateRelease chan struct{}
}

func (s *pack03DynamicSystem) Apply(ctx context.Context, plan TunnelPlan) error {
	s.plan = plan
	return s.fakeSystem.Apply(ctx, plan)
}

func (s *pack03DynamicSystem) TunnelInterface(context.Context) (string, error) { return "wg0", nil }

func (s *pack03DynamicSystem) SetDynamicVPNRoutes(_ context.Context, routes []dynamicVPNRoute) error {
	if s.updateRelease != nil {
		close(s.updateStarted)
		<-s.updateRelease
		s.updateRelease = nil
	}
	s.plan.dynamicRoutes = slices.Clone(routes)
	s.current = s.plan.Readback()
	return nil
}

type pack03NativeRuntime struct{ nativeTestEngine }

func (r *pack03NativeRuntime) Disable(ctx context.Context) error {
	r.configuration = MihomoConfiguration{}
	return r.nativeTestEngine.Disable(ctx)
}

func (r *pack03NativeRuntime) ProcessStatus() MihomoProcessStatus {
	return MihomoProcessStatus{Ownership: "soha_owned", State: "running", PID: 123, ProcessEpoch: "fixture"}
}

func (r *pack03NativeRuntime) verifyNativeProbe(context.Context, nativeInterface, *nativeEnginePlan) error {
	return nil
}

type pack03NativePlatform struct {
	*nativeTestPlatform
	engine *pack03NativeRuntime
	system *pack03DynamicSystem
	plan   nativeInterceptionPlan
}

func (p *pack03NativePlatform) Snapshot(context.Context, nativeSession) (nativeSnapshot, error) {
	s := p.snap
	s.Interfaces, s.Routes = slices.Clone(s.Interfaces), slices.Clone(s.Routes)
	if len(p.system.current.Addresses) > 0 {
		wg := nativeInterface{ID: "wg", Name: "wg0", Index: 2, Kind: "tunnel", Addresses: []netip.Prefix{netip.MustParsePrefix(p.system.current.Addresses[0])}}
		s.Interfaces = append(s.Interfaces, wg)
		for _, raw := range p.system.current.Routes {
			s.Routes = append(s.Routes, nativeRoute{Destination: netip.MustParsePrefix(raw), Interface: wg})
		}
	}
	if plan := p.engine.configuration.NativePlan; plan != nil && plan.TUN {
		tun := nativeInterface{ID: "mihomo", Name: plan.Device, Index: 3, Kind: "tunnel", Addresses: []netip.Prefix{plan.TUNAddress, plan.TUNAddress6}}
		s.Interfaces = append(s.Interfaces, tun)
		for _, prefix := range p.plan.CapturePrefixes {
			s.Routes = append(s.Routes, nativeRoute{Destination: prefix, Interface: tun})
		}
	}
	return s, nil
}

func (p *pack03NativePlatform) PlanChanges(_ nativeSnapshot, plan nativeInterceptionPlan) ([]nativeChange, error) {
	p.plan = plan
	return []nativeChange{{ID: "bypass", Kind: "proxy", Field: "bypass", After: nativeValue{
		Present: true, Proxy: &nativeProxyValue{Strings: slices.Clone(plan.ProxyBypass)},
	}}}, nil
}

type pack03DNSListener struct {
	address *net.TCPAddr
	closed  chan struct{}
}

func (l *pack03DNSListener) Accept() (net.Conn, error) { <-l.closed; return nil, net.ErrClosed }
func (l *pack03DNSListener) Close() error              { close(l.closed); return nil }
func (l *pack03DNSListener) Addr() net.Addr            { return l.address }

type pack03DNSPacketConn struct{ *relayTestLoopback }

func (p pack03DNSPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestPack03DynamicWildcardRoutesRefreshActiveMihomoAndNative(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, base, peer := nativeTestExecutor(t)
		base.snap.Interfaces[0].Addresses = append(base.snap.Interfaces[0].Addresses, netip.MustParsePrefix("2001:db8:1::2/64"))
		system, engine := &pack03DynamicSystem{}, &pack03NativeRuntime{}
		platform := &pack03NativePlatform{nativeTestPlatform: base, engine: engine, system: system}
		e.native.platform, e.native.guard.platform, e.mihomo = platform, platform, engine
		e.dnsListeners = &nativeDNSListeners{
			tcp: func(_ string, address string) (net.Listener, error) {
				a := netip.MustParseAddrPort(address)
				if a.Port() == 0 {
					a = netip.AddrPortFrom(a.Addr(), 41234)
				}
				return &pack03DNSListener{net.TCPAddrFromAddrPort(a), make(chan struct{})}, nil
			},
			udp: func(string, *net.UDPAddr) (nativeDNSPacketConn, error) {
				return pack03DNSPacketConn{newRelayTestLoopback()}, nil
			},
		}
		client, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		gateway, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		e.wireGuard, err = NewExecutor(client, system)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		desired := desiredConfiguration(client.PublicKey(), gateway.PublicKey(), 1, now.Add(time.Minute))
		desired.WireGuard.Peers[0].EndpointHost = "192.0.2.200"
		desired.WireGuard.DNSServers = nil
		desired.WireGuard.RoutingFlavor = "split"
		desired.WireGuard.SplitDNSRules = []SplitDNSRule{{Kind: "wildcard_domain", Domain: "*.corp.internal", Nameservers: []string{"10.20.0.53"}}}
		c := managedMihomoConfiguration(9090)
		c.Protection.PolicyVersion = desired.PolicyVersion
		c.SourceType, c.SelectedProxy, c.SubscriptionURL = "manual_node", "", ""
		c.ManualNode = &MihomoManualNode{Protocol: "http", Server: "192.0.2.201", Port: 8443}
		desired.Mihomo = &c
		initial := e.Apply(t.Context(), desired, now)
		if initial.Status != "applied" {
			t.Fatalf("VPN and Mihomo apply failed: %+v", initial)
		}
		defer func() {
			if err := e.Disable(context.Background()); err != nil {
				t.Error(err)
			}
		}()
		status, err := e.SetInterception(t.Context(), peer, InterceptionIntent{RequestID: "enable", SystemProxy: true, TUN: true})
		if err != nil || !status.SystemProxy || !status.TUN {
			t.Fatalf("native activation failed: %+v, %v", status, err)
		}
		d := e.splitDNSState
		rule := d.match("host.corp.internal")
		if rule == nil {
			t.Fatal("wildcard rule unavailable")
		}
		v4 := netip.MustParsePrefix("10.42.1.2/32")
		v6 := netip.MustParsePrefix("2001:db8:2::12/128")
		answer := func(ttl uint32, body dnsmessage.ResourceBody) error {
			return d.rewrite(t.Context(), rule, &dnsmessage.Message{Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{TTL: ttl}, Body: body}}})
		}
		done := make(chan error, 2)
		go func() { done <- answer(1, &dnsmessage.AResource{A: v4.Addr().As4()}) }()
		go func() { done <- answer(3, &dnsmessage.AAAAResource{AAAA: v6.Addr().As16()}) }()
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		check := func(has4, has6 bool) {
			t.Helper()
			synctest.Wait()
			e.mu.Lock()
			defer e.mu.Unlock()
			live := engine.configuration
			if e.native.status.State != interceptionActive || e.native.status.Generation != status.Generation || e.native.session != peer.session || live.NativePlan == nil || !live.NativePlan.TUN {
				t.Fatalf("native interception lost its owner or intent: %+v", e.native.status)
			}
			// Managed manual rendering normally receives its bootstrap node from the controller.
			live.BootstrapNodes = []map[string]any{{"name": mihomoManualProxyName, "type": "http", "server": c.ManualNode.Server, "port": c.ManualNode.Port}}
			live.GuardPort, live.GuardProxyPort, live.GuardDirectPort = 18080, 18081, 18082
			live.GuardProxySecret, live.GuardDirectSecret = strings.Repeat("p", 32), strings.Repeat("d", 32)
			raw, err := renderMihomoConfiguration(live, "", "127.0.0.1", "127.0.0.1:9090", "fixture")
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				TUN struct {
					IPv4 []string `yaml:"inet4-route-exclude-address"`
					IPv6 []string `yaml:"inet6-route-exclude-address"`
				} `yaml:"tun"`
			}
			if err := yaml.Unmarshal([]byte(raw), &parsed); err != nil {
				t.Fatal(err)
			}
			for _, route := range []struct {
				prefix   netip.Prefix
				present  bool
				excludes []string
			}{{v4, has4, parsed.TUN.IPv4}, {v6, has6, parsed.TUN.IPv6}} {
				ip := route.prefix.String()
				for name, routes := range map[string][]string{
					"Mihomo bypass": live.BypassCIDRs, "Mihomo VPN": live.VPNRoutes, "OS bypass": base.value.Proxy.Strings,
					"WireGuard": system.current.Routes, "TUN exclusions": route.excludes,
				} {
					if slices.Contains(routes, ip) != route.present {
						t.Errorf("%s route %s present = %v, want %v", name, ip, !route.present, route.present)
					}
				}
				captured := slices.ContainsFunc(platform.plan.CapturePrefixes, func(p netip.Prefix) bool { return p.Contains(route.prefix.Addr()) })
				if captured == route.present {
					t.Errorf("native TUN capture for %s = %v, want %v", ip, captured, !route.present)
				}
			}
			if system.applyCalls != 1 || system.disableCalls != 0 {
				t.Fatalf("dynamic routes recreated WireGuard: %d applies / %d disables", system.applyCalls, system.disableCalls)
			}
		}
		check(true, true)
		if observed := e.Verify(t.Context(), desired, time.Now()); observed.Status != "applied" || !validReadbackHash(observed.ReadbackHash) {
			t.Fatalf("dynamic routes invalidated active verification: %+v", observed)
		}
		time.Sleep(1250 * time.Millisecond)
		check(false, true)
		time.Sleep(2 * time.Second)
		check(false, false)
		if observed := e.Verify(t.Context(), desired, time.Now()); observed != initial {
			t.Fatalf("expired dynamic routes left changed state: %+v, want %+v", observed, initial)
		}
		started, release := make(chan struct{}), make(chan struct{})
		e.mu.Lock()
		system.updateStarted, system.updateRelease = started, release
		e.mu.Unlock()
		go func() { done <- answer(10, &dnsmessage.AResource{A: v4.Addr().As4()}) }()
		<-started
		disabled := make(chan error, 1)
		go func() { disabled <- e.Disable(t.Context()) }()
		close(release)
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if err := <-disabled; err != nil {
			t.Fatal(err)
		}
		if !peer.session.(*nativeTestSession).closed || base.value.Present || len(system.plan.dynamicRoutes) != 0 {
			t.Fatal("VPN disable left native or WireGuard route state")
		}
		if err := answer(10, &dnsmessage.AResource{A: v4.Addr().As4()}); err == nil {
			t.Fatal("a DNS answer escaped its retired VPN session")
		}
	})
}
