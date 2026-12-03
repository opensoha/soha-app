package endpointservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPack03SubnetMappingRoutesAndHostBits(t *testing.T) {
	mappingA := VPNSubnetMapping{SiteID: "site-a", RealCIDR: "192.168.1.0/24", VirtualCIDR: "100.96.1.0/24"}
	mappingB := VPNSubnetMapping{SiteID: "site-b", RealCIDR: mappingA.RealCIDR, VirtualCIDR: "100.96.2.0/24"}
	wg := &WireGuardConfiguration{Addresses: []string{"100.96.0.2/32", "fd10::2/128"}, SubnetMappings: []VPNSubnetMapping{mappingA, mappingB}}
	declared := []string{mappingA.RealCIDR, mappingA.VirtualCIDR, mappingB.VirtualCIDR}
	build := func() ([]string, []TunnelPeer, error) {
		return mappedTunnelRoutes(wg, declared, []TunnelPeer{
			{PublicKey: "peer-a", AllowedIPs: []string{mappingA.VirtualCIDR, mappingA.RealCIDR}},
			{PublicKey: "peer-b", AllowedIPs: []string{mappingB.VirtualCIDR}},
		})
	}
	routes, peers, err := build()
	if err != nil || !slices.Equal(routes, []string{mappingA.VirtualCIDR, mappingB.VirtualCIDR}) || slices.Contains(peers[0].AllowedIPs, mappingA.RealCIDR) {
		t.Fatalf("duplicate raw prefix was not suppressed: %v %v %v", routes, peers, err)
	}
	wg.SubnetMappings[1].PrimaryForRawCIDR = true
	_, peers, err = build()
	if err != nil || !slices.Contains(peers[1].AllowedIPs, mappingA.RealCIDR) || slices.Contains(peers[0].AllowedIPs, mappingA.RealCIDR) {
		t.Fatalf("primary raw route mismatch: %v %v", peers, err)
	}
	wg.SubnetMappings[0].PrimaryForRawCIDR = true
	if _, _, err := build(); err == nil {
		t.Fatal("two raw route primaries accepted")
	}

	for _, tc := range []struct{ name, input, from, to, want string }{
		{"IPv4 host bits", "192.168.1.198", "192.168.1.128/25", "100.96.1.0/25", "100.96.1.70"},
		{"IPv6 host bits", "fd00:1:2:3:abcd::12", "fd00:1:2:3:8000::/65", "fd00:5:6:7::/65", "fd00:5:6:7:2bcd::12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := netip.MustParseAddr(tc.input)
			from, to := netip.MustParsePrefix(tc.from), netip.MustParsePrefix(tc.to)
			output, ok := translateVPNAddress(input, from, to)
			roundtrip, inverse := translateVPNAddress(output, to, from)
			if !ok || output.String() != tc.want || !inverse || input != roundtrip {
				t.Fatalf("translation %s, inverse %s", output, roundtrip)
			}
		})
	}
	for _, virtual := range []string{"100.96.0.0/24", "198.18.2.0/24"} {
		wg.SubnetMappings = []VPNSubnetMapping{{SiteID: "test", VirtualCIDR: virtual, RealCIDR: mappingA.RealCIDR}}
		if _, err := subnetMappings(wg); err == nil {
			t.Fatalf("accepted occupied prefix %s", virtual)
		}
	}
}

func TestPack03SplitDNSWildcardRouteLifecycleAndResolverIsolation(t *testing.T) {
	if _, err := splitDNSRules(&WireGuardConfiguration{WildcardDomains: []string{"*"}}); err == nil {
		t.Fatal("bare wildcard accepted")
	}
	wg := &WireGuardConfiguration{SplitDNSRules: []SplitDNSRule{
		{Kind: "wildcard_domain", Domain: "*.corp.internal", SiteID: "a", Nameservers: []string{"10.0.0.53"}},
		{Kind: "fqdn", Domain: "exact.corp.internal", SiteID: "a", Nameservers: []string{"10.0.0.54"}},
	}}
	rules, err := splitDNSRules(wg)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	var applied []dynamicVPNRoute
	writes := 0
	d := &splitDNSCoordinator{rules: rules, sessionID: "session-a", until: clock.Add(time.Minute), now: func() time.Time { return clock },
		protected: []netip.Prefix{netip.MustParsePrefix("192.0.2.5/32")},
		update: func(_ context.Context, routes []dynamicVPNRoute) error {
			writes++
			applied = routes
			return nil
		}}
	rule := d.match("api.corp.internal")
	if rule == nil || d.match("corp.internal") != nil || d.match("notcorp.internal") != nil || d.match("exact.corp.internal").Kind != "fqdn" {
		t.Fatal("unexpected label or exact-name match")
	}
	answer := dnsmessage.Message{Answers: []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{TTL: 2}, Body: &dnsmessage.AResource{A: [4]byte{10, 22, 4, 8}}},
		{Header: dnsmessage.ResourceHeader{TTL: 3}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("fd00::5").As16()}},
		{Header: dnsmessage.ResourceHeader{TTL: 5}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 5}}},
		{Header: dnsmessage.ResourceHeader{TTL: 5}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 9}}},
	}}
	if err := d.rewrite(t.Context(), rule, &answer); err != nil || writes != 1 || len(applied) != 2 ||
		applied[0].Prefix != netip.MustParsePrefix("10.22.4.8/32") || applied[0].SessionID != "session-a" ||
		applied[1].Prefix != netip.MustParsePrefix("fd00::5/128") {
		t.Fatalf("unexpected dynamic routes: %v (%v)", applied, err)
	}
	clock = clock.Add(2300 * time.Millisecond)
	if err := d.expire(t.Context(), false); err != nil || len(applied) != 1 || applied[0].Prefix.Bits() != 128 {
		t.Fatalf("TTL expiration failed: %v (%v)", applied, err)
	}
	if err := d.expire(t.Context(), true); err != nil || len(applied) != 0 {
		t.Fatalf("disconnect failed: %v (%v)", applied, err)
	}

	var targets []netip.AddrPort
	proxy := &nativeDNSProxy{splitDNS: d, until: clock.Add(time.Minute), dial: func(_ context.Context, _ string, p netip.AddrPort) (net.Conn, error) {
		targets = append(targets, p)
		return nil, errors.New("unreachable")
	}}
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("api.corp.internal."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	raw, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.exchange(t.Context(), raw); err == nil || !slices.Equal(targets, []netip.AddrPort{netip.MustParseAddrPort("10.0.0.53:53")}) {
		t.Fatalf("VPN resolver failure leaked upstream: %v (%v)", targets, err)
	}
}

type splitDNSFixtureConn struct {
	net.Conn
	server netip.AddrPort
}

func (c splitDNSFixtureConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.server) }

func TestPack03SplitDNSNXDomainAndVirtualAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		code dnsmessage.RCode
	}{
		{"NXDOMAIN stops after the VPN resolver", dnsmessage.RCodeNameError},
		{"maps site A answer before response", dnsmessage.RCodeSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := []SplitDNSRule{{Kind: "wildcard_domain", Domain: "*.corp.internal", SiteID: "a", Nameservers: []string{"10.0.0.53", "10.0.0.54"}}}
			d := &splitDNSCoordinator{rules: rules, static: []string{"100.96.1.0/24"}, until: time.Now().Add(time.Minute), now: time.Now,
				mappings: []subnetMapping{{VPNSubnetMapping: VPNSubnetMapping{SiteID: "a"}, real: netip.MustParsePrefix("192.168.1.0/24"), virtual: netip.MustParsePrefix("100.96.1.0/24")}}}
			dials := 0
			fixtureErr := make(chan error, 1)
			proxy := &nativeDNSProxy{splitDNS: d, until: d.until, dial: func(_ context.Context, _ string, remote netip.AddrPort) (net.Conn, error) {
				dials++
				if dials != 1 {
					return nil, errors.New("unexpected fallback")
				}
				a, b := net.Pipe()
				go func() {
					defer func() { _ = b.Close() }()
					buffer := make([]byte, 512)
					n, err := b.Read(buffer)
					var query dnsmessage.Message
					if err == nil {
						err = query.Unpack(buffer[:n])
					}
					if err != nil {
						fixtureErr <- err
						return
					}
					reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RCode: tc.code}, Questions: query.Questions}
					if tc.code == dnsmessage.RCodeSuccess {
						reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 5}, Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 42}}}}
					}
					raw, err := reply.Pack()
					if err == nil {
						_, err = b.Write(raw)
					}
					fixtureErr <- err
				}()
				return splitDNSFixtureConn{Conn: a, server: remote}, nil
			}}
			query := dnsmessage.Message{Header: dnsmessage.Header{ID: 73}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("host.corp.internal."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
			raw, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}
			raw, err = proxy.exchange(t.Context(), raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-fixtureErr; err != nil {
				t.Fatal(err)
			}
			var reply dnsmessage.Message
			if err := reply.Unpack(raw); err != nil || reply.RCode != tc.code || reply.ID != query.ID || dials != 1 {
				t.Fatalf("unexpected VPN DNS result %+v (%v), dials %d", reply, err, dials)
			}
			if tc.code == dnsmessage.RCodeSuccess && reply.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{100, 96, 1, 42} {
				t.Fatalf("unmapped DNS answer: %+v", reply)
			}
		})
	}
}
