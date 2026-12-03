package endpointservice

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type subnetMapping struct {
	VPNSubnetMapping
	real, virtual netip.Prefix
}

var vpnFakeIPPools = []netip.Prefix{
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("fdf8::/18"),
	netip.MustParsePrefix("fdfe:dcba:9876::/48"),
	netip.MustParsePrefix("fdfe:dcba:9875::/48"),
}

func subnetMappings(wg *WireGuardConfiguration) ([]subnetMapping, error) {
	if len(wg.SubnetMappings) > 256 {
		return nil, errors.New("too many VPN subnet mappings")
	}
	var mappings []subnetMapping
	occupied := slices.Clone(vpnFakeIPPools)
	if len(wg.SubnetMappings) > 0 || hasVPNRoutingOptions(wg) {
		for _, raw := range wg.Addresses {
			p, err := canonicalMihomoPrefix(raw)
			if err != nil || overlapsVPNPrefix(p, occupied) {
				return nil, errors.New("VPN overlay overlaps a protected prefix")
			}
			occupied = append(occupied, p)
		}
	}
	primary := map[netip.Prefix]bool{}
	siteCIDRs := map[[2]string]bool{}
	for _, m := range wg.SubnetMappings {
		real, err := canonicalMihomoPrefix(m.RealCIDR)
		virtual, virErr := canonicalMihomoPrefix(m.VirtualCIDR)
		key := [2]string{m.SiteID, m.RealCIDR}
		if err != nil || virErr != nil || !identifierPattern.MatchString(m.SiteID) ||
			real.Addr().BitLen() != virtual.Addr().BitLen() || real.Bits() != virtual.Bits() ||
			overlapsVPNPrefix(virtual, occupied) || virtual.Overlaps(real) || siteCIDRs[key] ||
			m.PrimaryForRawCIDR && primary[real] {
			return nil, errors.New("invalid or overlapping VPN subnet mapping")
		}
		for _, previous := range mappings {
			if previous.real.Overlaps(virtual) || previous.virtual.Overlaps(real) || previous.SiteID == m.SiteID && previous.real.Overlaps(real) {
				return nil, errors.New("ambiguous VPN subnet mapping")
			}
		}
		primary[real] = primary[real] || m.PrimaryForRawCIDR
		siteCIDRs[key] = true
		occupied = append(occupied, virtual)
		mappings = append(mappings, subnetMapping{VPNSubnetMapping: m, real: real, virtual: virtual})
	}
	return mappings, nil
}

func overlapsVPNPrefix(prefix netip.Prefix, others []netip.Prefix) bool {
	return slices.ContainsFunc(others, prefix.Overlaps)
}

func translateVPNAddress(address netip.Addr, source, target netip.Prefix) (netip.Addr, bool) {
	if !source.Contains(address) || source.Bits() != target.Bits() || source.Addr().BitLen() != target.Addr().BitLen() {
		return address, false
	}
	result := target.Masked().Addr().AsSlice()
	input := address.AsSlice()
	for i := range result {
		hostBits := min(8, max(0, (i+1)*8-source.Bits()))
		result[i] |= input[i] & byte((1<<hostBits)-1)
	}
	translated, ok := netip.AddrFromSlice(result)
	return translated, ok
}

func mappedTunnelRoutes(wg *WireGuardConfiguration, routes []string, peers []TunnelPeer) ([]string, []TunnelPeer, error) {
	mappings, err := subnetMappings(wg)
	if err != nil {
		return nil, nil, err
	}
	declaredRoutes := slices.Clone(routes)
	routes = slices.Clone(routes)
	owners := make([]int, len(mappings))
	for i, m := range mappings {
		var virtualOwners, realOwners []int
		for j, peer := range peers {
			if slices.Contains(peer.AllowedIPs, m.VirtualCIDR) {
				virtualOwners = append(virtualOwners, j)
			}
			if slices.Contains(peer.AllowedIPs, m.RealCIDR) {
				realOwners = append(realOwners, j)
			}
		}
		if len(virtualOwners) == 1 {
			owners[i] = virtualOwners[0]
		} else if len(virtualOwners) == 0 && len(realOwners) == 1 {
			owners[i] = realOwners[0]
		} else {
			return nil, nil, errors.New("VPN virtual subnet requires a unique peer")
		}
		if !slices.Contains(declaredRoutes, m.RealCIDR) && !slices.Contains(declaredRoutes, m.VirtualCIDR) {
			return nil, nil, errors.New("VPN subnet mapping lacks a declared route")
		}
	}
	for i, m := range mappings {
		owner := &peers[owners[i]]
		if !slices.Contains(routes, m.VirtualCIDR) {
			routes = append(routes, m.VirtualCIDR)
		}
		if !slices.Contains(owner.AllowedIPs, m.VirtualCIDR) {
			owner.AllowedIPs = append(owner.AllowedIPs, m.VirtualCIDR)
		}
		duplicate := slices.ContainsFunc(mappings[:i], func(other subnetMapping) bool { return other.real == m.real }) ||
			slices.ContainsFunc(mappings[i+1:], func(other subnetMapping) bool { return other.real == m.real })
		if !duplicate {
			continue
		}
		if !slices.ContainsFunc(mappings[:i], func(other subnetMapping) bool { return other.real == m.real }) {
			routes, err = removeVPNRawPrefix(routes, m.real)
			if err != nil {
				return nil, nil, err
			}
			for j := range peers {
				peers[j].AllowedIPs, err = removeVPNRawPrefix(peers[j].AllowedIPs, m.real)
				if err != nil {
					return nil, nil, err
				}
			}
		}
	}
	for _, m := range mappings {
		if !m.PrimaryForRawCIDR || slices.Contains(routes, m.RealCIDR) {
			continue
		}
		routes = append(routes, m.RealCIDR)
	}
	for i, m := range mappings {
		if m.PrimaryForRawCIDR && !slices.Contains(peers[owners[i]].AllowedIPs, m.RealCIDR) {
			peers[owners[i]].AllowedIPs = append(peers[owners[i]].AllowedIPs, m.RealCIDR)
		}
	}
	var all []string
	for i := range peers {
		if len(peers[i].AllowedIPs) == 0 {
			return nil, nil, errors.New("WireGuard peer is missing authorized routes")
		}
		slices.Sort(peers[i].AllowedIPs)
		all = append(all, peers[i].AllowedIPs...)
	}
	routes, err = canonicalRoutePrefixes(routes, false, wg.RoutingFlavor == "global")
	slices.Sort(all)
	if err != nil || len(routes) > 256 || !slices.Equal(routes, all) {
		return nil, nil, errors.New("peer routes do not match endpoint routes")
	}
	return routes, peers, nil
}

func removeVPNRawPrefix(raw []string, drop netip.Prefix) ([]string, error) {
	var result []string
	for _, value := range raw {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, err
		}
		parts, err := nativeSubtract([]netip.Prefix{p}, drop)
		if err != nil {
			return nil, err
		}
		for _, part := range parts {
			result = append(result, part.String())
		}
	}
	return result, nil
}

func validVPNRouteAuthorization(wg *WireGuardConfiguration, addresses, routes []string, desired ConfigurationDesired, now time.Time) bool {
	base := slices.Clone(wg.Routes)
	for _, mapping := range wg.SubnetMappings {
		if !slices.Contains(base, mapping.RealCIDR) {
			base = append(base, mapping.RealCIDR)
		}
	}
	if !validFirewallRules(wg.FirewallRules, addresses, desired.NetworkLeases, desired.ResourceLeases, base, now) {
		return false
	}
	for _, route := range routes {
		if routesCoveredByLeases([]string{route}, desired.NetworkLeases, desired.ResourceLeases, wg.FirewallRules, now) {
			continue
		}
		mapped := slices.ContainsFunc(wg.SubnetMappings, func(m VPNSubnetMapping) bool {
			return route == m.VirtualCIDR && routesCoveredByLeases([]string{m.RealCIDR}, desired.NetworkLeases, desired.ResourceLeases, wg.FirewallRules, now)
		})
		if !mapped {
			return false
		}
	}
	return len(routes) > 0
}

func splitDNSRules(wg *WireGuardConfiguration) ([]SplitDNSRule, error) {
	if len(wg.SplitDNSRules)+len(wg.WildcardDomains) > 128 {
		return nil, errors.New("too many VPN DNS rules")
	}
	rules := slices.Clone(wg.SplitDNSRules)
	for _, domain := range wg.WildcardDomains {
		if _, err := vpnDNSDomain("wildcard_domain", domain); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(rules, func(r SplitDNSRule) bool {
			return r.Kind == "wildcard_domain" && strings.EqualFold(strings.TrimSuffix(r.Domain, "."), strings.TrimSuffix(domain, "."))
		}) {
			continue
		}
		rules = append(rules, SplitDNSRule{Kind: "wildcard_domain", Domain: domain, Nameservers: wg.DNSServers})
	}
	seen := map[string]bool{}
	for i, r := range rules {
		name, err := vpnDNSDomain(r.Kind, r.Domain)
		if err != nil || seen[name] || r.SiteID != "" && !identifierPattern.MatchString(r.SiteID) ||
			len(r.Nameservers) == 0 || len(r.Nameservers) > 8 {
			return nil, errors.New("invalid VPN split DNS rule")
		}
		for _, raw := range r.Nameservers {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
				return nil, errors.New("invalid VPN split DNS nameserver")
			}
		}
		seen[name] = true
		rules[i].Domain = name
		rules[i].Nameservers = slices.Clone(r.Nameservers)
	}
	return rules, nil
}

func vpnDNSDomain(kind, domain string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(domain, "."))
	suffix := name
	if kind == "wildcard_domain" && strings.HasPrefix(name, "*.") {
		suffix = strings.TrimPrefix(name, "*.")
	} else if kind != "fqdn" {
		return "", errors.New("invalid VPN DNS wildcard")
	}
	if !validEndpointHost(suffix) || !strings.Contains(suffix, ".") || netipMustAddress(suffix) || strings.Contains(suffix, "*") {
		return "", errors.New("invalid VPN DNS domain")
	}
	return name, nil
}

func netipMustAddress(raw string) bool {
	_, err := netip.ParseAddr(raw)
	return err == nil
}

type dynamicVPNRoute struct {
	SessionID string
	SiteID    string
	Prefix    netip.Prefix
	ExpiresAt time.Time
}

type splitDNSCoordinator struct {
	rules          []SplitDNSRule
	mappings       []subnetMapping
	static         []string
	protected      []netip.Prefix
	protectedHosts []string
	sessionID      string
	until          time.Time
	mu             sync.Mutex
	updateMu       sync.Mutex
	routes         map[netip.Prefix]dynamicVPNRoute
	closed         bool
	update         func(context.Context, []dynamicVPNRoute) error
	coordinate     func(context.Context, func(context.Context) error) error
	project        func(context.Context, []dynamicVPNRoute, func(context.Context) error) error
	stop           context.CancelFunc
	now            func() time.Time
}

func (d *splitDNSCoordinator) match(host string) *SplitDNSRule {
	if slices.Contains(d.protectedHosts, host) {
		return nil
	}
	var best *SplitDNSRule
	for i := range d.rules {
		rule := &d.rules[i]
		if rule.Kind == "fqdn" && host == rule.Domain {
			return rule
		}
		if rule.Kind == "wildcard_domain" && strings.HasSuffix(host, rule.Domain[1:]) &&
			(best == nil || len(rule.Domain) > len(best.Domain)) {
			best = rule
		}
	}
	return best
}

func (d *splitDNSCoordinator) rewrite(ctx context.Context, rule *SplitDNSRule, reply *dnsmessage.Message) error {
	if reply.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	if d.coordinate != nil {
		// The route change can finish after the requesting DNS listener closes.
		staged := *reply
		staged.Answers = slices.Clone(reply.Answers)
		for i := range staged.Answers {
			switch body := staged.Answers[i].Body.(type) {
			case *dnsmessage.AResource:
				copy := *body
				staged.Answers[i].Body = &copy
			case *dnsmessage.AAAAResource:
				copy := *body
				staged.Answers[i].Body = &copy
			}
		}
		if err := d.coordinate(ctx, func(ctx context.Context) error { return d.rewriteRoutes(ctx, rule, &staged) }); err != nil {
			return err
		}
		*reply = staged
		return nil
	}
	return d.rewriteRoutes(ctx, rule, reply)
}

func (d *splitDNSCoordinator) rewriteRoutes(ctx context.Context, rule *SplitDNSRule, reply *dnsmessage.Message) error {
	d.updateMu.Lock()
	defer d.updateMu.Unlock()
	d.mu.Lock()
	now := d.now()
	if d.closed || !d.until.After(now) {
		d.mu.Unlock()
		return errors.New("split DNS grant expired")
	}
	pending := make(map[netip.Prefix]dynamicVPNRoute, len(d.routes))
	for p, route := range d.routes {
		if route.ExpiresAt.After(now) {
			pending[p] = route
		}
	}
	protected := slices.Clone(d.protected)
	d.mu.Unlock()
	for i := range reply.Answers {
		record := &reply.Answers[i]
		var ip netip.Addr
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(body.AAAA)
		default:
			continue
		}
		expires := minTime(d.until, now.Add(time.Duration(record.Header.TTL)*time.Second))
		record.Header.TTL = uint32(expires.Sub(now) / time.Second)
		for _, m := range d.mappings {
			if m.SiteID != rule.SiteID {
				continue
			}
			if mapped, ok := translateVPNAddress(ip, m.real, m.virtual); ok {
				ip = mapped
				if ip.Is4() {
					record.Body = &dnsmessage.AResource{A: ip.As4()}
				} else {
					record.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
				}
				break
			}
		}
		p := netip.PrefixFrom(ip, ip.BitLen())
		if rule.Kind != "wildcard_domain" || !ip.IsGlobalUnicast() || ip.Is4In6() ||
			prefixWithinAny(p, d.static) || overlapsVPNPrefix(p, protected) || overlapsVPNPrefix(p, vpnFakeIPPools) {
			continue
		}
		old, exists := pending[p]
		if exists && old.SiteID != rule.SiteID {
			return errors.New("split DNS address belongs to another VPN site")
		}
		// TTL=0 may still be used by the initiating connection.
		expires = minTime(d.until, now.Add(max(time.Second, expires.Sub(now))))
		if !exists || old.ExpiresAt.Before(expires) {
			pending[p] = dynamicVPNRoute{SessionID: d.sessionID, SiteID: rule.SiteID, Prefix: p, ExpiresAt: expires}
		}
	}
	return d.commit(ctx, pending, true)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (d *splitDNSCoordinator) expire(ctx context.Context, disconnect bool) error {
	if !disconnect && d.coordinate != nil {
		return d.coordinate(ctx, func(ctx context.Context) error { return d.expireRoutes(ctx, false) })
	}
	return d.expireRoutes(ctx, disconnect)
}

func (d *splitDNSCoordinator) expireRoutes(ctx context.Context, disconnect bool) error {
	d.updateMu.Lock()
	defer d.updateMu.Unlock()
	d.mu.Lock()
	pending := make(map[netip.Prefix]dynamicVPNRoute, len(d.routes))
	if disconnect {
		d.closed = true
	} else {
		now := d.now()
		for p, r := range d.routes {
			if r.ExpiresAt.After(now) {
				pending[p] = r
			}
		}
	}
	d.mu.Unlock()
	return d.commit(ctx, pending, !disconnect)
}

func (d *splitDNSCoordinator) commit(ctx context.Context, pending map[netip.Prefix]dynamicVPNRoute, project bool) error {
	if len(pending) > 256 {
		return errors.New("too many dynamic VPN routes")
	}
	d.mu.Lock()
	unchanged := len(d.routes) == len(pending) && !hasNewVPNRoute(d.routes, pending)
	if unchanged {
		d.routes = pending
	}
	d.mu.Unlock()
	if unchanged {
		return nil
	}
	if d.update == nil {
		return errors.New("dynamic VPN routing is unavailable")
	}
	list := make([]dynamicVPNRoute, 0, len(pending))
	for _, r := range pending {
		list = append(list, r)
	}
	slices.SortFunc(list, func(a, b dynamicVPNRoute) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	install := func(ctx context.Context) error {
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, route := range list {
			if overlapsVPNPrefix(route.Prefix, d.protected) {
				return errors.New("dynamic VPN route overlaps a physical destination")
			}
		}
		if err := d.update(ctx, list); err != nil {
			return err
		}
		d.routes = pending
		return nil
	}
	if project && d.project != nil {
		return d.project(ctx, list, install)
	}
	return install(ctx)
}

func hasNewVPNRoute(existing, pending map[netip.Prefix]dynamicVPNRoute) bool {
	for p := range pending {
		if _, found := existing[p]; !found {
			return true
		}
	}
	return false
}

func (d *splitDNSCoordinator) dynamicRoutes() []dynamicVPNRoute {
	d.mu.Lock()
	defer d.mu.Unlock()
	routes := make([]dynamicVPNRoute, 0, len(d.routes))
	for _, route := range d.routes {
		routes = append(routes, route)
	}
	return routes
}

func (d *splitDNSCoordinator) protectAddresses(prefixes []netip.Prefix) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for p := range d.routes {
		if overlapsVPNPrefix(p, prefixes) {
			return errors.New("VPN DNS route overlaps a physical destination")
		}
	}
	d.protected = append(d.protected, prefixes...)
	return nil
}

func (d *splitDNSCoordinator) hasDynamicAddress(address netip.Addr) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, found := d.routes[netip.PrefixFrom(address, address.BitLen())]
	return !d.closed && found
}
