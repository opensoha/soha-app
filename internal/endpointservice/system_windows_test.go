//go:build windows

package endpointservice

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestWindowsAdapterPreflightRejectsForeignAndRecordedInterfaces(t *testing.T) {
	t.Parallel()
	requested := windows.GUID{Data1: 1}
	actual := windows.GUID{Data1: 2}
	foreign := windows.GUID{Data1: 3}
	for _, tc := range []struct {
		name      string
		alias     string
		guid      windows.GUID
		conflicts bool
	}{
		{name: "foreign public alias", alias: "SoHa0", guid: foreign, conflicts: true},
		{name: "foreign staging alias", alias: "unique staging", guid: foreign, conflicts: true},
		{name: "renamed requested GUID", alias: "other", guid: requested, conflicts: true},
		{name: "renamed actual GUID differs from request", alias: "other", guid: actual, conflicts: true},
		{name: "unrelated adapter", alias: "Ethernet", guid: foreign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var row windows.MibIfRow2
			row.InterfaceGuid = tc.guid
			copy(row.Alias[:], windows.StringToUTF16(tc.alias))
			err := checkWindowsAdapterPreflight(
				[]windows.MibIfRow2{row},
				windowsAdapterRecord{Requested: requested, Actual: actual},
				"unique staging",
			)
			if tc.conflicts && !errors.Is(err, errWindowsAdapterConflict) || !tc.conflicts && err != nil {
				t.Fatalf("preflight returned %v, want conflict %v", err, tc.conflicts)
			}
		})
	}
}

func TestWindowsAdapterReadbackBindsActualGUIDLUIDAndIPMTU(t *testing.T) {
	t.Parallel()
	adapter := windowsAdapter{guid: windows.GUID{Data1: 2}, luid: 100}
	row := winipcfg.MibIfRow2{InterfaceGUID: adapter.guid, InterfaceLUID: adapter.luid}
	if !adapter.matchesInterface(&row) {
		t.Fatal("owned GUID and LUID were rejected")
	}
	row.InterfaceLUID++
	if adapter.matchesInterface(&row) {
		t.Fatal("a reused GUID with a different LUID was accepted")
	}
	row.InterfaceLUID--
	row.InterfaceGUID.Data1++
	if adapter.matchesInterface(&row) {
		t.Fatal("a reused LUID with a different GUID was accepted")
	}
	ip := winipcfg.MibIPInterfaceRow{InterfaceLUID: adapter.luid, InterfaceIndex: 15, NLMTU: 1360}
	if mtu, err := adapter.readIPMTU(&ip, 15, 1360); err != nil || mtu != 1360 {
		t.Fatalf("non-default MTU readback = %d, %v", mtu, err)
	}
	if _, err := adapter.readIPMTU(&ip, 15, 1420); err == nil {
		t.Fatal("MTU difference between IP families was accepted")
	}
	ip.InterfaceLUID++
	if _, err := adapter.readIPMTU(&ip, 15, 1360); err == nil {
		t.Fatal("IP MTU readback from a different interface was accepted")
	}
}

func TestWindowsPeerResolutionAndUnderlay(t *testing.T) {
	t.Parallel()
	plan := TunnelPlan{
		Peer:   TunnelPeer{Endpoint: "[2001:db8::11]:51820"},
		Routes: []string{"10.40.0.0/16"},
	}
	peer, err := resolveWindowsPeer(context.Background(), plan)
	if err != nil || peer != netip.MustParseAddrPort("[2001:db8::11]:51820") {
		t.Fatalf("literal endpoint = %v, %v", peer, err)
	}
	plan.Peer.Endpoint = "localhost:51820"
	peer, err = resolveWindowsPeer(context.Background(), plan)
	if err != nil || !peer.Addr().IsLoopback() || peer.Port() != 51820 {
		t.Fatalf("resolved hostname endpoint = %v, %v", peer, err)
	}
	candidates := []netip.Addr{netip.MustParseAddr("10.40.7.7"), netip.MustParseAddr("2001:db8::11")}
	peer, err = selectWindowsPeer(candidates, 51820, plan)
	if err != nil || peer != netip.MustParseAddrPort("[2001:db8::11]:51820") {
		t.Fatalf("endpoint selected despite tunnel recursion = %v, %v", peer, err)
	}
	if _, err := selectWindowsPeer(candidates[:1], 51820, plan); err == nil {
		t.Fatal("expected tunnel recursion to reject the resolved endpoint")
	}
}

func TestWindowsWireGuardIpcReadback(t *testing.T) {
	t.Parallel()
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := peerKey.PublicKey()
	now := time.Unix(1000, 0)
	raw := func(seconds int64) []byte {
		return fmt.Appendf(nil, "private_key=%x\npublic_key=%x\npreshared_key=%064x\n"+
			"endpoint=[2001:db8::1]:51820\nallowed_ip=10.40.0.0/16\n"+
			"last_handshake_time_sec=%d\nlast_handshake_time_nsec=0\npersistent_keepalive_interval=25\n",
			private[:], public[:], 0, seconds)
	}
	readback, err := parseWindowsWireGuard(raw(now.Unix()), now)
	if err != nil || readback.PublicKey != private.PublicKey().String() ||
		readback.Peer.PublicKey != public.String() || readback.Peer.Endpoint != "[2001:db8::1]:51820" ||
		readback.Peer.PersistentKeepaliveSeconds != 25 || len(readback.Peer.AllowedIPs) != 1 {
		t.Fatalf("unexpected IPC readback %+v, %v", readback, err)
	}
	if _, err := parseWindowsWireGuard(raw(0), now); !errors.Is(err, errWindowsHandshake) {
		t.Fatalf("stale device readback returned %v", err)
	}
	duplicated := fmt.Appendf(raw(now.Unix()), "public_key=%x\n", public[:])
	if _, err := parseWindowsWireGuard(duplicated, now); err == nil {
		t.Fatal("IPC readback accepted a second peer")
	}
}

func TestWindowsRouteConflictsIgnoreDefaultOnly(t *testing.T) {
	t.Parallel()
	requested := []netip.Prefix{netip.MustParsePrefix("10.40.0.0/16")}
	defaultRoute := netip.MustParsePrefix("0.0.0.0/0")
	unrelated := netip.MustParsePrefix("10.41.0.0/16")
	overlap := netip.MustParsePrefix("10.40.1.0/24")
	if err := checkWindowsRouteConflicts([]netip.Prefix{defaultRoute, unrelated}, requested); err != nil {
		t.Fatal(err)
	}
	if err := checkWindowsRouteConflicts([]netip.Prefix{defaultRoute, overlap}, requested); err == nil {
		t.Fatal("foreign route overlap was accepted")
	}
}

func TestWindowsLegacyServiceRequiresCompleteRegistration(t *testing.T) {
	t.Parallel()
	const executable = `C:\Program Files\WireGuard\wireguard.exe`
	const profile = `C:\ProgramData\OpenSoha\Endpoint\soha0.conf.dpapi`
	owned := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		BinaryPathName:   windows.ComposeCommandLine([]string{executable, "/tunnelservice", profile}),
		Dependencies:     []string{"Nsi", "TcpIp"},
		ServiceStartName: "LocalSystem",
		DisplayName:      "WireGuard Tunnel: soha0",
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}
	if err := validateLegacyRegistration(owned, executable, profile); err != nil {
		t.Fatalf("owned registration rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*mgr.Config)
	}{
		{name: "same filename different executable", change: func(c *mgr.Config) {
			c.BinaryPathName = windows.ComposeCommandLine([]string{`C:\Elsewhere\wireguard.exe`, "/tunnelservice", profile})
		}},
		{name: "different profile directory", change: func(c *mgr.Config) {
			c.BinaryPathName = windows.ComposeCommandLine([]string{executable, "/tunnelservice", `C:\Elsewhere\soha0.conf.dpapi`})
		}},
		{name: "different SCM service account", change: func(c *mgr.Config) { c.ServiceStartName = "LocalService" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := owned
			tc.change(&foreign)
			if err := validateLegacyRegistration(foreign, executable, profile); !errors.Is(err, errWindowsLegacyForeign) {
				t.Fatalf("foreign registration returned %v", err)
			}
		})
	}
}
