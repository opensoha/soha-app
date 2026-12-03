package networkdoctor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

type interfaceDetail struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Status     string   `json:"status"`
	MTU        int      `json:"mtu,omitempty"`
	IPv4       []string `json:"ipv4,omitempty"`
	IPv6       []string `json:"ipv6,omitempty"`
	MACAddress string   `json:"macAddress,omitempty"`
	Tunnel     string   `json:"tunnel,omitempty"`
	Active     bool     `json:"active"`
}

func (doctor *Doctor) checkNIC(ctx context.Context) CheckItem {
	_ = ctx
	interfaces, err := doctor.inspectInterfaces()
	item := CheckItem{
		ID:    "nic",
		Title: "Network adapters",
	}
	if err != nil {
		item.Status = CheckError
		item.Code = "nic_enumeration_failed"
		item.Summary = "Unable to enumerate local network interfaces."
		item.Remediation = "Restart the Soha App. If the adapter list remains unavailable, check the operating system network service and restart the computer."
		item.Details = map[string]any{"error": errSummary(err)}
		return item
	}

	active := make([]interfaceDetail, 0, len(interfaces))
	activeAddresses := 0
	mtuWarnings := []string{}
	tunnels := []interfaceDetail{}
	for _, iface := range interfaces {
		if iface.Active {
			active = append(active, iface)
			activeAddresses += len(iface.IPv4) + len(iface.IPv6)
		}
		if iface.Tunnel != "" {
			tunnels = append(tunnels, iface)
		}
		if iface.Status == "up" && iface.MTU > 0 && iface.MTU < 1280 {
			mtuWarnings = append(mtuWarnings, iface.Name)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Name < active[j].Name })

	item.Details = map[string]any{
		"interfaces":       interfaces,
		"activeInterfaces": active,
		"tunnelInterfaces": tunnels,
		"mtuWarnings":      mtuWarnings,
	}
	if len(active) == 0 {
		item.Status = CheckError
		item.Code = "nic_no_active_interface"
		item.Summary = "No active non-loopback network interface was found."
		item.Remediation = "Connect Wi-Fi or Ethernet, verify the adapter is enabled, then run the check again."
		return item
	}
	if activeAddresses == 0 {
		item.Status = CheckError
		item.Code = "nic_no_active_address"
		item.Summary = fmt.Sprintf("%d active interface(s) found, but none has a usable IP address.", len(active))
		item.Remediation = "Renew the DHCP lease or reconnect the adapter, then run the check again."
		return item
	}

	status := CheckOK
	code := ""
	remediation := ""
	if len(mtuWarnings) > 0 {
		status = CheckWarning
		code = "nic_mtu_low"
		remediation = "Set the affected adapter MTU to at least 1280 bytes for IPv6 compatibility, or contact your network administrator."
	}
	for _, tunnel := range tunnels {
		if tunnel.Status != "up" && status == CheckOK {
			status = CheckWarning
			code = "nic_tunnel_down"
			remediation = "Restart the Soha Network Service or reconnect the managed VPN, then run the check again."
		}
	}
	item.Status = status
	item.Code = code
	item.Remediation = remediation
	summary := fmt.Sprintf("%d active interface(s); %d address(es) configured", len(active), activeAddresses)
	if len(tunnels) > 0 {
		names := make([]string, 0, len(tunnels))
		for _, tunnel := range tunnels {
			names = append(names, tunnel.Name+" ("+tunnel.Status+")")
		}
		summary += "; tunnel: " + strings.Join(names, ", ")
	} else {
		summary += "; no tunnel interface present"
	}
	if len(mtuWarnings) > 0 {
		summary += "; low MTU: " + strings.Join(mtuWarnings, ", ")
	}
	item.Summary = summary
	return item
}

func (doctor *Doctor) inspectInterfaces() ([]interfaceDetail, error) {
	interfaces, err := doctor.interfaces()
	if err != nil {
		return nil, err
	}
	result := make([]interfaceDetail, 0, len(interfaces))
	for _, iface := range interfaces {
		loopback := iface.Flags&net.FlagLoopback != 0 || isLoopbackName(iface.Name)
		addresses, addressErr := doctor.interfaceAddrs(iface)
		if addressErr != nil {
			addresses = nil
		}
		ipv4, ipv6 := splitInterfaceAddresses(addresses)
		up := iface.Flags&net.FlagUp != 0
		kind := "physical"
		if loopback {
			kind = "loopback"
		}
		tunnel := tunnelKind(iface.Name)
		if tunnel != "" {
			kind = "tunnel"
		}
		detail := interfaceDetail{
			Name:       iface.Name,
			Kind:       kind,
			Status:     "down",
			MTU:        iface.MTU,
			IPv4:       ipv4,
			IPv6:       ipv6,
			MACAddress: iface.HardwareAddr.String(),
			Tunnel:     tunnel,
			Active:     up && !loopback && (len(ipv4) > 0 || len(ipv6) > 0),
		}
		if up {
			detail.Status = "up"
		}
		result = append(result, detail)
	}
	return result, nil
}

func isLoopbackName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "lo" || strings.HasPrefix(lower, "lo0") || strings.HasPrefix(lower, "loopback")
}

func splitInterfaceAddresses(addresses []net.Addr) ([]string, []string) {
	ipv4 := []string{}
	ipv6 := []string{}
	for _, address := range addresses {
		var text string
		switch value := address.(type) {
		case *net.IPNet:
			text = value.IP.String()
		case *net.IPAddr:
			text = value.IP.String()
			if value.Zone != "" {
				text += "%" + value.Zone
			}
		default:
			text = address.String()
		}
		ipText, _, _ := strings.Cut(text, "/")
		host, _, _ := strings.Cut(ipText, "%")
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if ip.Is4() {
			ipv4 = append(ipv4, ipText)
			continue
		}
		ipv6 = append(ipv6, ipText)
	}
	sort.Strings(ipv4)
	sort.Strings(ipv6)
	return ipv4, ipv6
}

func tunnelKind(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "wintun"), strings.Contains(lower, "soha"):
		return "wintun"
	case strings.HasPrefix(lower, "utun"), strings.Contains(lower, "wireguard"), strings.HasPrefix(lower, "wg"):
		return "utun"
	case strings.Contains(lower, "mihomo"), strings.HasPrefix(lower, "meta"):
		return "mihomo"
	default:
		return ""
	}
}

func (doctor *Doctor) checkDNS(ctx context.Context) CheckItem {
	item := CheckItem{ID: "dns", Title: "DNS resolution"}
	target, err := url.Parse(doctor.serverURL)
	if err != nil || target.Hostname() == "" {
		item.Status = CheckError
		item.Code = "dns_invalid_server"
		item.Summary = "The configured Soha Server address has no resolvable hostname."
		item.Remediation = "Set a valid HTTPS Soha Server address, then run the check again."
		item.Details = map[string]any{"error": "invalid_server_url"}
		return item
	}
	host := target.Hostname()
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		item.Status = CheckOK
		item.Summary = "The Soha Server is configured by IP address; DNS resolution is not required."
		item.Details = map[string]any{"host": host, "ipLiteral": ip.String()}
		return item
	}

	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	defer cancel()
	started := time.Now()
	addresses, lookupErr := doctor.lookupHost(probeCtx, host)
	elapsed := time.Since(started)
	item.LatencyMs = latencyPointer(elapsed)
	item.Details = map[string]any{"host": host, "addresses": addresses}
	if lookupErr != nil {
		item.Status = CheckError
		item.Code = "dns_resolution_failed"
		item.Summary = fmt.Sprintf("Unable to resolve %s.", host)
		item.Remediation = "Check DNS servers, reconnect the network, or confirm the server hostname with your administrator."
		item.Details["error"] = errSummary(lookupErr)
		return item
	}
	if len(addresses) == 0 {
		item.Status = CheckError
		item.Code = "dns_no_addresses"
		item.Summary = fmt.Sprintf("DNS returned no addresses for %s.", host)
		item.Remediation = "Flush the DNS cache or check the configured DNS servers, then run the check again."
		return item
	}
	fakeIPs := []string{}
	for _, raw := range addresses {
		address, parseErr := netip.ParseAddr(strings.Trim(raw, "[]"))
		if parseErr != nil {
			continue
		}
		if isMihomoFakeIP(address) {
			fakeIPs = append(fakeIPs, address.String())
		}
	}
	item.Details["fakeIPAddresses"] = fakeIPs
	if len(fakeIPs) > 0 {
		item.Status = CheckWarning
		item.Code = "dns_fake_ip_detected"
		item.Summary = fmt.Sprintf("%s resolves into the Mihomo Fake-IP range (%s).", host, strings.Join(fakeIPs, ", "))
		item.Remediation = "Add the Soha Server domain to the direct DNS/proxy bypass rules, or disable Fake-IP for this domain, then run the check again."
		return item
	}
	item.Status = CheckOK
	item.Summary = fmt.Sprintf("%s resolved to %s", host, strings.Join(addresses, ", "))
	return item
}

func isMihomoFakeIP(address netip.Addr) bool {
	ipv4Range := netip.MustParsePrefix("198.18.0.0/15")
	ipv6Range := netip.MustParsePrefix("fdf8::/18")
	return ipv4Range.Contains(address) || ipv6Range.Contains(address)
}

func (doctor *Doctor) checkWintunRuntime(ctx context.Context) CheckItem {
	item := CheckItem{ID: "wintun_runtime", Title: "Tunnel and runtime"}
	details := map[string]any{"platform": doctor.platform}
	item.Details = details

	var runtimeStatus endpointservice.Status
	runtimeErr := errors.New("runtime status probe is unavailable")
	if doctor.runtimeStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		runtimeStatus, runtimeErr = doctor.runtimeStatus(probeCtx)
		cancel()
	}
	details["runtimeState"] = runtimeStatus.State
	details["runtimePhase"] = runtimeStatus.Phase
	details["mihomoMode"] = runtimeStatus.MihomoMode
	if runtimeErr != nil {
		item.Status = CheckError
		item.Code = "wintun_service_unavailable"
		item.Summary = "Soha Network Service did not return a runtime status."
		item.Remediation = "Start or reinstall Soha Network Service, then run the check again."
		details["error"] = errSummary(runtimeErr)
		return item
	}

	componentIssue := ""
	componentWarning := ""
	if doctor.platform == "windows" {
		if doctor.executableDir == "" {
			componentWarning = "The executable directory is unavailable, so bundled Wintun/mihomo hashes could not be verified."
		} else if doctor.verifyComponents != nil {
			probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
			components, componentErr := doctor.verifyComponents(probeCtx, doctor.executableDir, doctor.platform, doctor.arch)
			cancel()
			details["components"] = components
			if componentErr != nil {
				item.Status = CheckError
				item.Code = "wintun_components_missing"
				item.Summary = "The bundled Wintun or mihomo component could not be verified."
				item.Remediation = "Repair the Soha installation so wintun.dll and mihomo/mihomo.exe are present, then run the check again."
				details["componentError"] = errSummary(componentErr)
				return item
			}
			if !components.WintunPresent || !components.MihomoPresent {
				componentIssue = "wintun.dll or mihomo/mihomo.exe is missing"
			} else if components.ManifestAvailable && !components.HashVerified {
				componentIssue = "the bundled Wintun or mihomo hash does not match the pinned manifest"
			} else if !components.ManifestAvailable {
				componentWarning = "Bundled components are present, but no pinned component manifest was found for hash verification."
			}
		} else {
			componentWarning = "Bundled Wintun/mihomo verification is unavailable."
		}
	}

	interfaces, _ := doctor.inspectInterfaces()
	tunnels := []interfaceDetail{}
	for _, iface := range interfaces {
		if iface.Tunnel != "" {
			tunnels = append(tunnels, iface)
		}
	}
	details["tunnelInterfaces"] = tunnels
	tunnelUp := false
	for _, tunnel := range tunnels {
		if tunnel.Status == "up" {
			tunnelUp = true
			break
		}
	}

	mihomoWarning := ""
	if doctor.mihomoStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		mihomo, mihomoErr := doctor.mihomoStatus(probeCtx)
		cancel()
		if mihomoErr != nil {
			mihomoWarning = "mihomo status is unavailable"
			details["mihomoError"] = errSummary(mihomoErr)
		} else {
			details["mihomoConfigured"] = mihomo.Configured
			details["mihomoProfileId"] = mihomo.ProfileID
			if runtimeStatus.MihomoMode == "app_subscription" && !mihomo.Configured {
				mihomoWarning = "the App subscription proxy is not configured"
			}
		}
	}

	if componentIssue != "" {
		item.Status = CheckError
		item.Code = "wintun_components_missing"
		item.Summary = "Runtime components are invalid: " + componentIssue + "."
		item.Remediation = "Repair the Soha installation so the pinned Wintun and mihomo components are restored."
		return item
	}
	if runtimeStatus.State == "connected" && doctor.platform != "windows" && !tunnelUp {
		item.Status = CheckWarning
		item.Code = "wintun_tunnel_missing"
		item.Summary = "The VPN reports connected, but no active utun/WireGuard tunnel interface was found."
		item.Remediation = "Reconnect the managed VPN or restart Soha Network Service, then run the check again."
		return item
	}
	if runtimeStatus.State == "degraded" {
		item.Status = CheckWarning
		item.Code = "wintun_runtime_degraded"
		item.Summary = "Soha Network Service reports a degraded runtime state."
		item.Remediation = "Run the one-click self-heal, then reconnect the managed network if the warning persists."
		return item
	}
	if mihomoWarning != "" {
		item.Status = CheckWarning
		item.Code = "wintun_mihomo_unavailable"
		item.Summary = "The tunnel runtime is available, but " + mihomoWarning + "."
		item.Remediation = "Open the proxy tab, refresh or configure the mihomo subscription, then run the check again."
		return item
	}

	item.Status = CheckOK
	item.Summary = "Soha Network Service is ready"
	if runtimeStatus.State != "" {
		item.Summary += " (" + runtimeStatus.State + ")"
	}
	if tunnelUp {
		item.Summary += "; tunnel interface is up"
	}
	if doctor.platform == "windows" {
		if componentWarning != "" {
			item.Status = CheckWarning
			item.Code = "wintun_hash_unverified"
			item.Summary += "; " + componentWarning
			item.Remediation = "Repair or reinstall from the signed Soha package so the pinned component hashes can be verified."
		} else {
			item.Summary += "; Wintun and mihomo hashes verified"
		}
	}
	if componentWarning != "" && item.Status == CheckOK {
		item.Status = CheckWarning
		item.Code = "wintun_hash_unverified"
		item.Summary = strings.TrimSuffix(item.Summary, "; "+componentWarning) + "; " + componentWarning
		item.Remediation = "Repair or reinstall from the signed Soha package so the pinned component hashes can be verified."
	}
	return item
}

func (doctor *Doctor) checkCertificates(ctx context.Context) CheckItem {
	item := CheckItem{ID: "certificates", Title: "Certificates and enrollment"}
	details := map[string]any{}
	item.Details = details
	status := CheckOK
	code := ""
	remediation := ""
	setIssue := func(next CheckStatus, nextCode, nextRemediation string) {
		if statusSeverity(next) > statusSeverity(status) {
			status = worseStatus(status, next)
			code = nextCode
			remediation = nextRemediation
		}
	}

	target, parseErr := url.Parse(doctor.serverURL)
	if parseErr != nil || target.Hostname() == "" {
		item.Status = CheckError
		item.Code = "certificates_tls_failed"
		item.Summary = "The server URL is invalid, so TLS and enrollment state cannot be verified."
		item.Remediation = "Set a valid Soha Server address, then run the check again."
		details["error"] = "invalid_server_url"
		return item
	}
	summary := []string{}
	if target.Scheme != "https" {
		setIssue(CheckWarning, "certificates_tls_not_used", "Use an HTTPS Soha Server address for certificate validation.")
		summary = append(summary, "TLS is not used by the configured HTTP server")
	} else {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		started := time.Now()
		tlsResult, tlsErr := doctor.tlsProbe(probeCtx, doctor.serverURL)
		cancel()
		if tlsErr != nil || !tlsResult.Checked {
			item.Status = CheckError
			item.Code = "certificates_tls_failed"
			item.Summary = "TLS handshake with the Soha Server failed."
			item.Remediation = "Check the system clock and trusted root certificates, or contact your administrator to confirm the server certificate."
			details["error"] = errSummary(tlsErr)
			details["tls"] = tlsResult
			item.LatencyMs = latencyPointer(time.Since(started))
			return item
		}
		details["tls"] = tlsResult
		item.LatencyMs = latencyPointer(tlsResult.Duration)
		if tlsResult.DaysRemaining <= 0 {
			setIssue(CheckError, "certificates_expired", "Renew the Soha Server TLS certificate, then run the check again.")
		} else if tlsResult.DaysRemaining < 30 {
			setIssue(CheckWarning, "certificates_expiring", "Ask your administrator to renew the Soha Server TLS certificate before it expires.")
		}
		if tlsResult.Version == "TLS 1.0" || tlsResult.Version == "TLS 1.1" {
			setIssue(CheckWarning, "certificates_weak_tls", "Disable TLS 1.0/1.1 on the Soha Server and require TLS 1.2 or newer.")
		}
		summary = append(summary, fmt.Sprintf("TLS certificate valid until %s (%d days remaining, %s)",
			tlsResult.ExpiresAt.UTC().Format(time.RFC3339), tlsResult.DaysRemaining, tlsResult.Version))
	}

	if doctor.admissionStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		admission, admissionErr := doctor.admissionStatus(probeCtx)
		cancel()
		details["admission"] = admission
		if admissionErr != nil {
			details["admissionError"] = errSummary(admissionErr)
			setIssue(CheckWarning, "certificates_admission_unavailable", "Refresh the Soha Network Service connection or reinstall this device's admission profile, then run the check again.")
		} else {
			if !admission.CertificateUntil.IsZero() {
				days := int(time.Until(admission.CertificateUntil).Hours() / 24)
				details["admissionCertificateDaysRemaining"] = days
				if days <= 0 {
					setIssue(CheckError, "certificates_admission_expired", "Renew this device's EAP certificate or enroll the device again, then run the check again.")
				} else if days < 30 {
					setIssue(CheckWarning, "certificates_expiring", "Renew this device's EAP certificate before it expires.")
				}
			}
			actionRequired := false
			for _, profile := range admission.Profiles {
				switch profile.State {
				case "authorization_expired":
					setIssue(CheckError, "certificates_admission_expired", "Renew this device's EAP authorization or enroll the device again, then run the check again.")
				case "drift", "action_required", "installation_required", "activation_pending":
					actionRequired = true
				}
			}
			if actionRequired {
				setIssue(CheckWarning, "certificates_admission_requires_action", "Open the Wi-Fi/Wired admission panel and complete the pending certificate or profile action.")
			}
			if admission.Diagnostic != "" {
				details["admissionDiagnostic"] = admission.Diagnostic
			}
			if admission.Supported {
				summary = append(summary, fmt.Sprintf("%d admission profile(s)", len(admission.Profiles)))
			}
		}
	}

	if doctor.enrollmentStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		enrollment, enrollmentErr := doctor.enrollmentStatus(probeCtx)
		cancel()
		details["enrollment"] = enrollment
		if enrollmentErr != nil {
			details["enrollmentError"] = errSummary(enrollmentErr)
			setIssue(CheckWarning, "certificates_enrollment_unavailable", "Sign in again or restart Soha Network Service, then run the check again.")
		} else {
			switch enrollment.State {
			case "enrolled", "approved", "issued":
				summary = append(summary, "device enrollment is active")
			case "revoked", "removed", "recovery_required", "conflict", "rejected", "expired":
				setIssue(CheckError, "certificates_enrollment_revoked", "Enroll this device again or ask your administrator to restore its network access.")
			case "", "unavailable":
				setIssue(CheckWarning, "certificates_enrollment_unavailable", "Complete this device's enrollment, then run the check again.")
			default:
				setIssue(CheckWarning, "certificates_enrollment_incomplete", "Complete the pending device enrollment or approval, then run the check again.")
			}
		}
	}

	item.Status = status
	item.Code = code
	item.Remediation = remediation
	if len(summary) == 0 {
		item.Summary = "No certificate or enrollment issue was detected."
	} else {
		item.Summary = strings.Join(summary, "; ")
	}
	return item
}

func (doctor *Doctor) checkGateway(ctx context.Context) CheckItem {
	item := CheckItem{ID: "gateway", Title: "Gateway reachability"}
	details := map[string]any{}
	item.Details = details
	if strings.TrimSpace(doctor.serverURL) == "" {
		item.Status = CheckError
		item.Code = "gateway_invalid_server"
		item.Summary = "No Soha Server address is configured."
		item.Remediation = "Configure the organization Soha Server address, then run the check again."
		return item
	}

	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	started := time.Now()
	probe, probeErr := doctor.gatewayProbe(probeCtx, doctor.serverURL)
	cancel()
	details["probe"] = probe
	item.LatencyMs = latencyPointer(time.Since(started))
	if probe.LatencyMs > 0 {
		item.LatencyMs = latencyPointer(time.Duration(probe.LatencyMs) * time.Millisecond)
	}
	if probeErr != nil {
		item.Status = CheckError
		item.Code = "gateway_probe_failed"
		item.Summary = "The Soha Server health endpoint could not be reached."
		item.Remediation = "Check internet access, DNS, proxy rules and the Soha Server address, then run the check again."
		details["error"] = errSummary(probeErr)
		return item
	}
	if probe.StatusCode == 0 {
		item.Status = CheckError
		item.Code = "gateway_probe_failed"
		item.Summary = "The gateway probe returned no HTTP status."
		item.Remediation = "Check internet access and the Soha Server address, then run the check again."
		return item
	}

	if doctor.runtimeStatus != nil {
		runtimeCtx, runtimeCancel := context.WithTimeout(ctx, defaultProbeTimeout)
		runtimeStatus, runtimeErr := doctor.runtimeStatus(runtimeCtx)
		runtimeCancel()
		details["runtimeState"] = runtimeStatus.State
		details["gatewayId"] = runtimeStatus.GatewayID
		details["sessionActive"] = runtimeStatus.SessionID != "" && runtimeStatus.State == "connected"
		details["sessionValidUntil"] = runtimeStatus.SessionValidUntil
		if runtimeErr != nil {
			details["runtimeError"] = errSummary(runtimeErr)
		}
	}

	status := CheckOK
	code := ""
	remediation := ""
	if probe.StatusCode >= 500 {
		status = CheckError
		code = "gateway_unhealthy"
		remediation = "Wait for the Soha Server to recover or contact your administrator, then run the check again."
	} else if probe.StatusCode >= 400 {
		status = CheckWarning
		code = "gateway_not_found"
		remediation = "Confirm the Soha Server address points to a compatible deployment."
	} else if strings.EqualFold(probe.HealthStatus, "degraded") {
		status = CheckWarning
		code = "gateway_unhealthy"
		remediation = "Wait for the Soha Server to recover or contact your administrator, then run the check again."
	}
	if state, _ := details["runtimeState"].(string); state == "degraded" && status == CheckOK {
		status = CheckWarning
		code = "gateway_runtime_degraded"
		remediation = "Run the one-click self-heal and reconnect the managed network if the warning persists."
	}
	if state, _ := details["runtimeState"].(string); state == "connected" {
		if gateway, _ := details["gatewayId"].(string); gateway == "" && status == CheckOK {
			status = CheckWarning
			code = "gateway_session_incomplete"
			remediation = "Disconnect and reconnect the managed network session, then run the check again."
		}
	}
	item.Status = status
	item.Code = code
	item.Remediation = remediation
	item.Summary = fmt.Sprintf("HTTP %d from %s in %d ms", probe.StatusCode, probe.URL, probe.LatencyMs)
	if state, _ := details["runtimeState"].(string); state != "" {
		item.Summary += "; runtime " + state
	}
	if gateway, _ := details["gatewayId"].(string); gateway != "" {
		item.Summary += ", gateway " + gateway
	}
	return item
}

func (doctor *Doctor) checkCoexistence(ctx context.Context) CheckItem {
	item := CheckItem{ID: "coexistence", Title: "Proxy and VPN coexistence"}
	details := map[string]any{}
	item.Details = details
	status := CheckOK
	code := ""
	remediation := ""
	setIssue := func(next CheckStatus, nextCode, nextRemediation string) {
		if statusSeverity(next) > statusSeverity(status) {
			status = worseStatus(status, next)
			code = nextCode
			remediation = nextRemediation
		}
	}

	if doctor.interceptionStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		interception, interceptionErr := doctor.interceptionStatus(probeCtx)
		cancel()
		details["interception"] = interception
		if interceptionErr != nil {
			if errors.Is(interceptionErr, endpointservice.ErrIPCUnsupported) {
				details["supported"] = false
			} else {
				details["interceptionError"] = errSummary(interceptionErr)
				setIssue(CheckWarning, "coexistence_status_unavailable", "Refresh Soha Network Service, then run the check again.")
			}
		} else {
			switch interception.State {
			case "cleanup_pending":
				setIssue(CheckError, "coexistence_cleanup_pending", "Run the one-click self-heal reset to restore the previous system proxy and TUN settings.")
			case "failed":
				setIssue(CheckError, "coexistence_failed", "Run the one-click self-heal reset. If it fails, review the system proxy and adapter settings before retrying.")
			case "suspended":
				setIssue(CheckWarning, "coexistence_suspended", "Restore the local proxy takeover after confirming the current account and server.")
			case "preparing", "stopping":
				setIssue(CheckWarning, "coexistence_state_pending", "Wait for the local proxy transition to finish, then run the check again.")
			}
			if interception.SystemProxy && interception.TUN {
				setIssue(CheckWarning, "coexistence_tunnel_and_proxy", "Disable one local takeover mode or verify that both SystemProxy and TUN are intentionally required.")
			}
		}
	}

	if doctor.runtimeStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		runtimeStatus, runtimeErr := doctor.runtimeStatus(probeCtx)
		cancel()
		details["runtimeState"] = runtimeStatus.State
		details["runtimePhase"] = runtimeStatus.Phase
		details["mihomoMode"] = runtimeStatus.MihomoMode
		if runtimeErr != nil {
			details["runtimeError"] = errSummary(runtimeErr)
			setIssue(CheckWarning, "coexistence_status_unavailable", "Refresh Soha Network Service, then run the check again.")
		} else if runtimeStatus.State == "degraded" {
			setIssue(CheckWarning, "coexistence_runtime_degraded", "Run the one-click self-heal, then reconnect the managed network if the warning persists.")
		}
	}

	if doctor.mihomoStatus != nil {
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		mihomo, mihomoErr := doctor.mihomoStatus(probeCtx)
		cancel()
		details["mihomoConfigured"] = mihomo.Configured
		if mihomoErr != nil {
			details["mihomoError"] = errSummary(mihomoErr)
			setIssue(CheckWarning, "coexistence_mihomo_unavailable", "Open the proxy tab and refresh the mihomo status, then run the check again.")
		}
	}

	item.Status = status
	item.Code = code
	item.Remediation = remediation
	if supported, ok := details["supported"].(bool); ok && !supported {
		item.Summary = "Local proxy interception is not supported on this platform; no coexistence conflict was found."
		return item
	}
	item.Summary = "No cleanup journal or degraded coexistence state was detected."
	if state, _ := details["runtimeState"].(string); state != "" {
		item.Summary += " VPN runtime: " + state + "."
	}
	return item
}

func defaultTLSProbe(ctx context.Context, rawServerURL string) (TLSProbeResult, error) {
	started := time.Now()
	result := TLSProbeResult{}
	target, err := url.Parse(rawServerURL)
	if err != nil {
		return result, err
	}
	if target.Scheme != "https" || target.Hostname() == "" {
		return result, nil
	}
	port := target.Port()
	if port == "" {
		port = "443"
	}
	result.ServerName = target.Hostname()
	dialer := &net.Dialer{Timeout: defaultProbeTimeout}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(target.Hostname(), port))
	if err != nil {
		result.Duration = time.Since(started)
		return result, err
	}
	defer func() { _ = connection.Close() }()
	tlsConnection := tls.Client(connection, &tls.Config{ServerName: target.Hostname(), MinVersion: tls.VersionTLS12})
	handshakeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	defer cancel()
	if err := tlsConnection.HandshakeContext(handshakeCtx); err != nil {
		result.Duration = time.Since(started)
		return result, err
	}
	state := tlsConnection.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		result.Duration = time.Since(started)
		return result, errors.New("server returned no certificate")
	}
	certificate := state.PeerCertificates[0]
	result.Checked = true
	result.Version = tlsVersionName(state.Version)
	result.Subject = certificate.Subject.String()
	result.Issuer = certificate.Issuer.String()
	result.DNSNames = append([]string(nil), certificate.DNSNames...)
	result.ExpiresAt = certificate.NotAfter
	result.DaysRemaining = int(time.Until(certificate.NotAfter).Hours() / 24)
	result.Duration = time.Since(started)
	return result, nil
}

func defaultGatewayProbe(ctx context.Context, rawServerURL string) (GatewayProbeResult, error) {
	target, err := url.Parse(rawServerURL)
	if err != nil || target.Hostname() == "" || (target.Scheme != "https" && target.Scheme != "http") {
		return GatewayProbeResult{}, errors.New("invalid server URL")
	}
	client := &http.Client{
		Timeout: defaultProbeTimeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSHandshakeTimeout:   defaultProbeTimeout,
			ResponseHeaderTimeout: defaultProbeTimeout,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	paths := []string{"/api/v1/healthz", "/healthz"}
	var lastResult GatewayProbeResult
	for index, path := range paths {
		probeURL := target.Scheme + "://" + target.Host + path
		started := time.Now()
		request, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if requestErr != nil {
			return lastResult, requestErr
		}
		request.Header.Set("Accept", "application/json")
		response, requestErr := client.Do(request)
		elapsed := time.Since(started)
		if requestErr != nil {
			return GatewayProbeResult{URL: probeURL, LatencyMs: elapsed.Milliseconds()}, requestErr
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		_ = response.Body.Close()
		lastResult = GatewayProbeResult{URL: probeURL, StatusCode: response.StatusCode, LatencyMs: elapsed.Milliseconds()}
		var health struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(body, &health) == nil {
			lastResult.HealthStatus = health.Status
		}
		if response.StatusCode == http.StatusNotFound && index < len(paths)-1 {
			continue
		}
		return lastResult, nil
	}
	return lastResult, nil
}

type networkComponentLock struct {
	Wintun struct {
		Version string `json:"version"`
		AMD64   string `json:"amd64"`
		ARM64   string `json:"arm64"`
	} `json:"wintun"`
	Mihomo struct {
		AMD64 struct {
			BinarySHA256 string `json:"binarySHA256"`
			Version      string `json:"version"`
		} `json:"amd64"`
		ARM64 struct {
			BinarySHA256 string `json:"binarySHA256"`
			Version      string `json:"version"`
		} `json:"arm64"`
	} `json:"mihomo"`
}

type bundledComponentManifest struct {
	Architecture  string `json:"architecture"`
	WintunVersion string `json:"wintunVersion"`
	WintunSHA256  string `json:"wintunSHA256"`
	MihomoVersion string `json:"mihomoVersion"`
	MihomoSHA256  string `json:"mihomoSHA256"`
}

func VerifyWindowsComponents(_ context.Context, executableDir, platform, arch string) (ComponentVerification, error) {
	result := ComponentVerification{}
	if platform != "windows" {
		result.Valid = true
		return result, nil
	}
	if executableDir == "" {
		return result, errors.New("executable directory is unavailable")
	}
	result.WintunPath = filepath.Join(executableDir, "wintun.dll")
	result.MihomoPath = filepath.Join(executableDir, "mihomo", "mihomo.exe")
	wintunInfo, wintunErr := os.Stat(result.WintunPath)
	result.WintunPresent = wintunErr == nil && wintunInfo.Mode().IsRegular()
	_, mihomoErr := os.Stat(result.MihomoPath)
	if mihomoErr != nil {
		alternate := filepath.Join(executableDir, "mihomo.exe")
		if info, err := os.Stat(alternate); err == nil && info.Mode().IsRegular() {
			result.MihomoPath = alternate
			mihomoErr = nil
		}
	}
	if mihomoErr == nil {
		info, err := os.Stat(result.MihomoPath)
		result.MihomoPresent = err == nil && info.Mode().IsRegular()
	}

	lockPath := filepath.Join(executableDir, "network-components.lock.json")
	manifestPath := filepath.Join(executableDir, "network-components.json")
	if raw, err := os.ReadFile(lockPath); err == nil {
		result.ManifestPath = lockPath
		result.ManifestAvailable = true
		var lock networkComponentLock
		if err := json.Unmarshal(raw, &lock); err != nil {
			return result, fmt.Errorf("decode network component lock: %w", err)
		}
		switch arch {
		case "amd64":
			result.WintunExpected = lock.Wintun.AMD64
			result.MihomoExpected = lock.Mihomo.AMD64.BinarySHA256
		case "arm64":
			result.WintunExpected = lock.Wintun.ARM64
			result.MihomoExpected = lock.Mihomo.ARM64.BinarySHA256
		default:
			result.Issues = append(result.Issues, "no pinned Wintun/mihomo hash for architecture "+arch)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, fmt.Errorf("read network component lock: %w", err)
	} else if raw, err := os.ReadFile(manifestPath); err == nil {
		result.ManifestPath = manifestPath
		result.ManifestAvailable = true
		var manifest bundledComponentManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return result, fmt.Errorf("decode bundled network component manifest: %w", err)
		}
		if manifest.Architecture != "" && manifest.Architecture != arch {
			result.Issues = append(result.Issues, "manifest architecture does not match this app")
		}
		result.WintunExpected = manifest.WintunSHA256
		result.MihomoExpected = manifest.MihomoSHA256
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, fmt.Errorf("read bundled network component manifest: %w", err)
	}

	if result.WintunPresent {
		result.WintunSHA256, _ = fileSHA256(result.WintunPath)
	}
	if result.MihomoPresent {
		result.MihomoSHA256, _ = fileSHA256(result.MihomoPath)
	}
	if !result.WintunPresent {
		result.Issues = append(result.Issues, "wintun.dll is missing")
	}
	if !result.MihomoPresent {
		result.Issues = append(result.Issues, "mihomo/mihomo.exe is missing")
	}
	if result.ManifestAvailable {
		if result.WintunExpected == "" || result.MihomoExpected == "" {
			result.Issues = append(result.Issues, "pinned component hashes are incomplete")
		} else {
			result.HashVerified = result.WintunPresent && result.MihomoPresent &&
				strings.EqualFold(result.WintunSHA256, result.WintunExpected) &&
				strings.EqualFold(result.MihomoSHA256, result.MihomoExpected)
			if !result.HashVerified {
				result.Issues = append(result.Issues, "Wintun or mihomo SHA256 does not match the pinned manifest")
			}
		}
	}
	result.Valid = result.WintunPresent && result.MihomoPresent && (result.HashVerified || !result.ManifestAvailable && len(result.Issues) == 0)
	return result, nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func errSummary(err error) string {
	if err == nil {
		return ""
	}
	var ipcError *endpointservice.IPCError
	if errors.As(err, &ipcError) && ipcError.Code != "" {
		return ipcError.Code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	return "unavailable"
}
