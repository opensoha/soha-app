package endpointservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

func hasVPNRoutingOptions(wg *WireGuardConfiguration) bool {
	return wg != nil && (wg.RoutingFlavor != "" || wg.CoexistencePolicy != "" || wg.InterceptionPreference != "" ||
		len(wg.WildcardDomains)+len(wg.SplitDNSRules)+len(wg.SubnetMappings) > 0)
}

func effectiveVPNCoexistence(wg *WireGuardConfiguration) string {
	if wg.RoutingFlavor == "global" && wg.CoexistencePolicy == "vpn_global_priority" {
		return "vpn_global_priority"
	}
	return "intersection"
}

func validateVPNRouting(wg *WireGuardConfiguration) error {
	if !slices.Contains([]string{"", "split", "global"}, wg.RoutingFlavor) ||
		!slices.Contains([]string{"", "intersection", "vpn_global_priority"}, wg.CoexistencePolicy) ||
		!slices.Contains([]string{"", "auto", "routing", "tun"}, wg.InterceptionPreference) {
		return errors.New("invalid VPN routing options")
	}
	_, err := splitDNSRules(wg)
	return err
}

func vpnInterceptionIntent(intent InterceptionIntent, configuration MihomoConfiguration) InterceptionIntent {
	if !intent.TUN && !intent.SystemProxy {
		return intent
	}
	if configuration.VPNCoexistence == "vpn_global_priority" || configuration.VPNInterception == "routing" {
		intent.TUN, intent.SystemProxy = false, true
	} else if configuration.VPNInterception == "tun" {
		intent.TUN = true
	}
	return intent
}

func vpnCorporateNames(rules []SplitDNSRule) []string {
	var domains []string
	for _, r := range rules {
		domain := r.Domain
		if r.Kind == "wildcard_domain" {
			domain = "+" + domain[1:]
		}
		domains = append(domains, domain)
	}
	return domains
}

func vpnTransportHosts(desired ConfigurationDesired) []string {
	var hosts []string
	add := func(address string) {
		if host, _, err := net.SplitHostPort(address); err == nil {
			hosts = append(hosts, host)
		}
	}
	if desired.WireGuard != nil {
		for _, peer := range desired.WireGuard.Peers {
			if peer.EndpointHost != "" {
				hosts = append(hosts, peer.EndpointHost)
			}
		}
	}
	if desired.VPNConnectivity != nil {
		for _, p := range desired.VPNConnectivity.Peers {
			for _, candidate := range p.Candidates {
				add(candidate)
			}
			if p.Relay != nil {
				r := desired.VPNConnectivity.RelayEndpoints[p.Relay.RelayID]
				add(r.TLSTCPAddr)
				add(r.UDPAddr)
			}
		}
	}
	if c := desired.Mihomo; c != nil {
		if c.ManualNode != nil {
			hosts = append(hosts, c.ManualNode.Server)
		}
		if source, err := url.Parse(c.SubscriptionURL); err == nil && source.Hostname() != "" {
			hosts = append(hosts, source.Hostname())
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

func vpnMihomoConfiguration(c *MihomoConfiguration, desired ConfigurationDesired, routes []string) error {
	wg := desired.WireGuard
	if wg == nil || !hasVPNRoutingOptions(wg) && desired.VPNConnectivity == nil {
		return nil
	}
	rules, err := splitDNSRules(wg)
	if err != nil {
		return err
	}
	c.VPNInterception = wg.InterceptionPreference
	c.VPNCoexistence = effectiveVPNCoexistence(wg)
	c.CorporateDNS = rules
	c.VPNControlHosts = append(vpnTransportHosts(desired), desired.underlayHosts...)
	slices.Sort(c.VPNControlHosts)
	c.VPNControlHosts = slices.Compact(c.VPNControlHosts)
	c.BypassCIDRs = append(slices.Clone(c.BypassCIDRs), routes...)
	c.BypassCIDRs = append(c.BypassCIDRs, wg.Addresses...)
	c.BypassHosts = append(slices.Clone(c.BypassHosts), c.VPNControlHosts...)
	for _, rule := range rules {
		if rule.Kind == "fqdn" {
			c.BypassHosts = append(c.BypassHosts, rule.Domain)
		}
	}
	slices.Sort(c.BypassCIDRs)
	c.BypassCIDRs = slices.Compact(c.BypassCIDRs)
	slices.Sort(c.BypassHosts)
	c.BypassHosts = slices.Compact(c.BypassHosts)
	return nil
}

func (e *CoordinatedExecutor) PathReadback() *WireGuardPathReadback {
	if w, ok := e.wireGuard.(interface{ PathReadback() *WireGuardPathReadback }); ok {
		return w.PathReadback()
	}
	return nil
}

func (e *CoordinatedExecutor) nativeDNSListeners() nativeDNSListeners {
	if e.dnsListeners != nil {
		return *e.dnsListeners
	}
	return systemNativeDNSListeners
}

func (e *CoordinatedExecutor) startSplitDNS(ctx context.Context, desired ConfigurationDesired, c *MihomoConfiguration) error {
	if len(c.CorporateDNS) == 0 {
		return nil
	}
	w, ok := e.wireGuard.(*Executor)
	if !ok {
		return errors.New("VPN split DNS needs an owned tunnel")
	}
	mappings, err := subnetMappings(desired.WireGuard)
	if err != nil {
		return err
	}
	static := c.VPNRoutes
	if len(c.VPNKernelRoutes) > 0 {
		static = c.VPNKernelRoutes
	}
	d := &splitDNSCoordinator{rules: c.CorporateDNS, mappings: mappings, static: static, until: desired.ValidUntil, now: time.Now}
	for _, lease := range desired.NetworkLeases {
		if d.sessionID == "" {
			d.sessionID = lease.SessionID
		}
	}
	if d.sessionID == "" && len(desired.ResourceLeases) > 0 {
		d.sessionID = desired.ResourceLeases[0].SessionID
	}
	if !identifierPattern.MatchString(d.sessionID) {
		return errors.New("VPN split DNS has no valid session")
	}
	if system, ok := w.system.(interface {
		SetDynamicVPNRoutes(context.Context, []dynamicVPNRoute) error
	}); ok {
		d.update = system.SetDynamicVPNRoutes
	}
	hosts := slices.Clone(c.VPNControlHosts)
	if e.native != nil {
		hosts = append(hosts, e.native.controls...)
	}
	for _, host := range hosts {
		d.protectedHosts = append(d.protectedHosts, strings.ToLower(strings.TrimSuffix(host, ".")))
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return errors.New("resolve protected VPN control address")
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			d.protected = append(d.protected, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	for _, rule := range d.rules {
		for _, raw := range rule.Nameservers {
			ip := netip.MustParseAddr(raw)
			p := netip.PrefixFrom(ip, ip.BitLen())
			if !prefixWithinAny(p, d.static) || overlapsVPNPrefix(p, d.protected) {
				return errors.New("corporate resolver is outside verified VPN routes")
			}
		}
	}
	start, stop := e.dynamicVPNRouteWorker(d)
	p, err := e.nativeDNSListeners().start(nil, nil, d.until, func(ctx context.Context, network string, remote netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, remote.String())
	}, d)
	if err != nil {
		stop()
		return err
	}
	e.splitDNS = p
	e.splitDNSState = d
	start()
	c.splitDNSState, c.splitDNSLookup = d, p
	c.CorporateDNSUpstream = p.endpoint()
	return nil
}

type dynamicVPNRouteJob struct {
	ctx  context.Context
	run  func(context.Context) error
	done chan error
}

func (e *CoordinatedExecutor) dynamicVPNRouteWorker(d *splitDNSCoordinator) (start func(), stop context.CancelFunc) {
	lifetime, stop := context.WithCancel(context.Background())
	d.stop = stop
	jobs := make(chan dynamicVPNRouteJob)
	d.coordinate = func(ctx context.Context, run func(context.Context) error) error {
		job := dynamicVPNRouteJob{ctx: ctx, run: run, done: make(chan error, 1)}
		select {
		case jobs <- job:
		case <-ctx.Done():
			return ctx.Err()
		case <-lifetime.Done():
			return lifetime.Err()
		}
		select {
		case err := <-job.done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-lifetime.Done():
			return lifetime.Err()
		}
	}
	d.project = e.projectDynamicVPNRoutes
	start = func() {
		go func() {
			for {
				select {
				case <-lifetime.Done():
					return
				case job := <-jobs:
					e.mu.Lock()
					err := context.Canceled
					if e.splitDNSState == d && lifetime.Err() == nil && job.ctx.Err() == nil {
						// Native reconfiguration can close the DNS listener that
						// submitted this job. Finish the transaction independently.
						ctx, cancel := context.WithTimeout(context.WithoutCancel(job.ctx), 30*time.Second)
						err = job.run(ctx)
						cancel()
					}
					e.mu.Unlock()
					job.done <- err
				}
			}
		}()
	}
	return start, stop
}

func (e *CoordinatedExecutor) projectDynamicVPNRoutes(ctx context.Context, routes []dynamicVPNRoute, install func(context.Context) error) error {
	var prefixes []string
	for _, route := range routes {
		prefixes = append(prefixes, route.Prefix.String())
	}
	current := e.previousMihomo
	var next MihomoConfiguration
	if e.mihomoActive && current != nil {
		next = withDynamicVPNRoutes(current.Configuration, prefixes)
		if len(next.VPNRoutes) > 256 || len(next.BypassCIDRs) > 256 {
			return errors.New("dynamic VPN exclusions exceed Mihomo route limits")
		}
	}
	var resume func(context.Context, []string) error
	if n := e.native; n != nil && n.status.State == interceptionActive && n.session != nil {
		var err error
		resume, err = e.suspendNativeForVPNRoutes(ctx, prefixes)
		if err != nil {
			return err
		}
	}
	if err := install(ctx); err != nil {
		if resume != nil {
			return errors.Join(err, resume(ctx, current.Configuration.dynamicVPNRoutes))
		}
		return err
	}
	for _, c := range []*MihomoConfiguration{e.proxyDesired, e.appDesired, e.narrowTemplate} {
		if c != nil && c.splitDNSState == e.splitDNSState {
			*c = withDynamicVPNRoutes(*c, prefixes)
		}
	}
	if resume != nil {
		return resume(ctx, prefixes)
	}
	if e.mihomoActive && current != nil {
		if err := e.applyNativeEngineLocked(ctx, next); err != nil {
			e.mihomoActive = false
			return errors.Join(err, e.mihomo.Disable(context.WithoutCancel(ctx)))
		}
	}
	return nil
}

func withoutVPNRoutes(routes, removals []string) []string {
	if len(removals) == 0 {
		return routes
	}
	return slices.DeleteFunc(slices.Clone(routes), func(raw string) bool { return slices.Contains(removals, raw) })
}

func withDynamicVPNRoutes(c MihomoConfiguration, prefixes []string) MihomoConfiguration {
	c.VPNRoutes = withoutVPNRoutes(c.VPNRoutes, c.dynamicVPNRoutes)
	c.BypassCIDRs = withoutVPNRoutes(c.BypassCIDRs, c.dynamicVPNBypasses)
	c.dynamicVPNRoutes = prefixes
	c.dynamicVPNBypasses = nil
	for _, prefix := range prefixes {
		if !slices.Contains(c.BypassCIDRs, prefix) {
			c.dynamicVPNBypasses = append(c.dynamicVPNBypasses, prefix)
		}
	}
	c.VPNRoutes = append(slices.Clone(c.VPNRoutes), prefixes...)
	c.BypassCIDRs = append(slices.Clone(c.BypassCIDRs), c.dynamicVPNBypasses...)
	return c
}

func vpnNativeExcludes(c MihomoConfiguration, controls []netip.Addr) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, raw := range c.BypassCIDRs {
		if p, err := netip.ParsePrefix(raw); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	for _, ip := range controls {
		prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(prefixes)
}

func writeVPNExcludes(output *strings.Builder, exclusions []netip.Prefix) {
	for _, category := range []struct {
		key  string
		bits int
	}{{"route-exclude-address", 0}, {"inet4-route-exclude-address", 32}, {"inet6-route-exclude-address", 128}} {
		var values []string
		for _, p := range exclusions {
			if category.bits == 0 || category.bits == p.Addr().BitLen() {
				values = append(values, "    - "+yamlString(p.String())+"\n")
			}
		}
		if len(values) > 0 {
			output.WriteString("  " + category.key + ":\n" + strings.Join(values, ""))
		}
	}
}

// Reserve physical control paths before applying any VPN routes. Global grants
// are partitioned so an underlay destination can never match a tunnel route.
func protectVPNUnderlay(ctx context.Context, desired ConfigurationDesired, plan *TunnelPlan) error {
	hosts := append(vpnTransportHosts(desired), desired.underlayHosts...)
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	var protected []netip.Prefix
	optional := vpnTransportHosts(desired)
	for _, host := range hosts {
		_, err := netip.ParseAddr(host)
		var addresses []netip.Addr
		if err == nil {
			addresses = []netip.Addr{netip.MustParseAddr(host)}
		} else {
			addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				// Path candidates are allowed to fail; any eventual dial must
				// still resolve outside the verified WireGuard routes.
				if desired.VPNConnectivity != nil && slices.Contains(optional, host) && !slices.Contains(desired.underlayHosts, host) {
					continue
				}
				return err
			}
		}
		for _, address := range addresses {
			ip := address.Unmap().WithZone("")
			p := netip.PrefixFrom(ip, ip.BitLen())
			if prefixWithinAny(p, plan.Addresses) {
				return errors.New("VPN underlay overlaps an overlay address")
			}
			if !slices.Contains(protected, p) {
				protected = append(protected, p)
			}
		}
	}
	if !plan.globalRoutes {
		for _, p := range protected {
			if prefixWithinAny(p, plan.Routes) {
				return errors.New("VPN route covers a physical endpoint")
			}
		}
		return nil
	}
	protected = append(protected, vpnFakeIPPools...)
	protected = append(protected, netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"))
	carve := func(raw []string) ([]string, error) {
		var prefixes []netip.Prefix
		for _, value := range raw {
			prefixes = append(prefixes, netip.MustParsePrefix(value))
		}
		prefixes, err := nativeSubtractAll(prefixes, protected)
		if err != nil || len(prefixes) > 256 {
			return nil, errors.New("VPN global route partition exceeds bounds")
		}
		var result []string
		for _, p := range prefixes {
			result = append(result, p.String())
		}
		slices.Sort(result)
		return result, nil
	}
	var err error
	plan.globalDefaults, err = carve(plan.globalDefaults)
	if err != nil {
		return err
	}
	plan.Routes, err = carve(plan.Routes)
	if err != nil {
		return err
	}
	plan.Peers = cloneTunnelPeers(plan.Peers)
	for i := range plan.Peers {
		plan.Peers[i].AllowedIPs, err = carve(plan.Peers[i].AllowedIPs)
		if err != nil || len(plan.Peers[i].AllowedIPs) == 0 {
			return errors.New("VPN peer has no usable routes after physical bypass")
		}
	}
	plan.Peer = singleTunnelPeer(plan.Peers)
	return nil
}

func vpnDefaultRoutes(routes []string) []string {
	var defaults []string
	for _, pair := range [][2]string{{"0.0.0.0/1", "128.0.0.0/1"}, {"::/1", "8000::/1"}} {
		if slices.Contains(routes, pair[0]) && slices.Contains(routes, pair[1]) {
			defaults = append(defaults, pair[:]...)
		}
	}
	return defaults
}

func vpnNativeRouteConflict(owned, foreign netip.Prefix, defaults []string) bool {
	return owned.Overlaps(foreign) && (foreign.Bits() <= owned.Bits() || !slices.Contains(defaults, owned.String()))
}

func retainVPNProjection(next *MihomoConfiguration, desired ConfigurationDesired, old MihomoConfiguration) error {
	dynamic := old.dynamicVPNRoutes
	old = withDynamicVPNRoutes(old, nil)
	next.DNSRecords = old.DNSRecords
	next.VPNRoutes = old.VPNRoutes
	next.VPNKernelRoutes, next.VPNDefaultRoutes = old.VPNKernelRoutes, old.VPNDefaultRoutes
	next.VPNInterface = old.VPNInterface
	next.splitDNSState, next.splitDNSLookup = old.splitDNSState, old.splitDNSLookup
	next.CorporateDNSUpstream = old.CorporateDNSUpstream
	if err := vpnMihomoConfiguration(next, desired, old.VPNRoutes); err != nil {
		return err
	}
	*next = withDynamicVPNRoutes(*next, dynamic)
	return nil
}
