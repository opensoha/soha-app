//go:build windows

package endpointservice

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func rejectWindowsRouteConflicts(plan TunnelPlan) error {
	prefixes := make([]netip.Prefix, 0, len(plan.Addresses)+len(plan.Routes))
	for _, raw := range append(slices.Clone(plan.Addresses), plan.Routes...) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("invalid requested tunnel prefix: %w", err)
		}
		prefixes = append(prefixes, prefix)
	}
	table, err := windowsRouteTable()
	if err != nil {
		return err
	}
	return checkWindowsRouteConflicts(table, prefixes, plan.globalDefaults)
}

func checkWindowsRouteConflicts(table, prefixes []netip.Prefix, defaults ...[]string) error {
	var active []string
	if len(defaults) == 1 {
		active = defaults[0]
	}
	for _, route := range table {
		if route.Bits() == 0 {
			continue
		}
		for _, planned := range prefixes {
			if vpnNativeRouteConflict(planned, route, active) {
				return fmt.Errorf("route %s conflicts with the requested Soha tunnel", route)
			}
		}
	}
	return nil
}

func windowsRouteTable() ([]netip.Prefix, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, fmt.Errorf("read Windows IP route table: %w", err)
	}
	if table == nil {
		return nil, nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	routes := make([]netip.Prefix, 0, table.NumEntries)
	for _, row := range table.Rows() {
		if prefix, ok := rowIPPrefix(row); ok {
			routes = append(routes, prefix)
		}
	}
	return routes, nil
}

func rowIPPrefix(row windows.MibIpForwardRow2) (netip.Prefix, bool) {
	var address netip.Addr
	switch row.DestinationPrefix.Prefix.Family {
	case windows.AF_INET:
		raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
		address = netip.AddrFrom4(raw.Addr)
	case windows.AF_INET6:
		raw := (*windows.RawSockaddrInet6)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
		address = netip.AddrFrom16(raw.Addr)
	default:
		return netip.Prefix{}, false
	}
	bits := int(row.DestinationPrefix.PrefixLength)
	if bits > address.BitLen() || address.Is4In6() || (bits > 0 && !address.IsGlobalUnicast() && !address.IsUnspecified()) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, bits).Masked(), true
}

func verifyInterfaceRoutes(luid winipcfg.LUID, expected, allowedExtras []string) error {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return fmt.Errorf("read WireGuard routes: %w", err)
	}
	if table == nil {
		return errors.New("WireGuard route table is empty")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	actual := []netip.Prefix{}
	for _, row := range table.Rows() {
		if winipcfg.LUID(row.InterfaceLuid) != luid {
			continue
		}
		if prefix, ok := rowIPPrefix(row); ok {
			if slices.Contains(expected, prefix.String()) && !windowsRouteIsOnLink(row) {
				return fmt.Errorf("WireGuard route %s uses an unexpected gateway", prefix)
			}
			actual = append(actual, prefix)
		}
	}
	return verifyRouteSet(actual, expected, allowedExtras)
}

func rejectWindowsForeignRoutes(ownedLUID winipcfg.LUID, routes []string, defaults []string) error {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return err
	}
	if table == nil {
		return errors.New("route table unavailable")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, row := range table.Rows() {
		if winipcfg.LUID(row.InterfaceLuid) == ownedLUID {
			continue
		}
		prefix, ok := rowIPPrefix(row)
		if !ok || prefix.Bits() == 0 {
			continue
		}
		for _, raw := range routes {
			wanted := netip.MustParsePrefix(raw)
			if vpnNativeRouteConflict(wanted, prefix, defaults) {
				return errors.New("another interface now overlaps the Soha tunnel")
			}
		}
	}
	return nil
}

func windowsRouteIsOnLink(row windows.MibIpForwardRow2) bool {
	switch row.NextHop.Family {
	case windows.AF_INET:
		hop := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
		return hop.Addr == [4]byte{}
	case windows.AF_INET6:
		hop := (*windows.RawSockaddrInet6)(unsafe.Pointer(&row.NextHop))
		return hop.Addr == [16]byte{}
	default:
		return false
	}
}
