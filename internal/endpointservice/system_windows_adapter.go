//go:build windows

package endpointservice

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var (
	emptyWindowsGUID          windows.GUID
	errWindowsAdapterConflict = errors.New("adapter_name_conflict")
	windowsRenameConnection   = windows.NewLazySystemDLL("nci.dll").NewProc("NciSetConnectionName")
)

type windowsAdapter struct {
	guid windows.GUID
	luid winipcfg.LUID
}

type windowsAdapterRecord struct {
	Requested windows.GUID
	Actual    windows.GUID
}

func (system *WindowsSystem) adapterRecordPath() string {
	return filepath.Join(filepath.Dir(system.configPath), "windows-adapter.json")
}

func (system *WindowsSystem) loadAdapterRecord() (windowsAdapterRecord, error) {
	var record windowsAdapterRecord
	err := readWindowsState(system.adapterRecordPath(), &record)
	if errors.Is(err, os.ErrNotExist) {
		return windowsAdapterRecord{}, nil
	}
	if err == nil && record.Requested == emptyWindowsGUID {
		err = errors.New("missing requested GUID in adapter ownership record")
	}
	return record, err
}

func (system *WindowsSystem) createWindowsAdapter(mtu int) (tun.Device, windowsAdapter, error) {
	directory := filepath.Dir(system.configPath)
	if err := ensureWindowsStateDirectory(directory); err != nil {
		return nil, windowsAdapter{}, err
	}
	record, err := system.loadAdapterRecord()
	if err != nil {
		return nil, windowsAdapter{}, err
	}
	if record.Requested == emptyWindowsGUID {
		record.Requested, err = windows.GenerateGUID()
		if err != nil {
			return nil, windowsAdapter{}, err
		}
		if err := writeWindowsState(system.adapterRecordPath(), record); err != nil {
			return nil, windowsAdapter{}, err
		}
	}
	staging, err := windows.GenerateGUID()
	if err != nil {
		return nil, windowsAdapter{}, err
	}
	// Wintun may rename the holder of a colliding alias. Stage under an unpredictable name
	// and use the GUID-scoped Windows rename, which refuses an existing public alias.
	stagingName := "Soha VPN " + staging.String()
	before, err := windowsAdapterTable()
	if err != nil {
		return nil, windowsAdapter{}, err
	}
	if err := checkWindowsAdapterPreflight(before, record, stagingName); err != nil {
		return nil, windowsAdapter{}, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, windowsAdapter{}, err
	}
	if err := regularFile(filepath.Join(filepath.Dir(executable), "wintun.dll")); err != nil {
		return nil, windowsAdapter{}, fmt.Errorf("bundled Wintun DLL: %w", err)
	}
	native, err := tun.CreateTUNWithRequestedGUID(stagingName, &record.Requested, mtu)
	if err != nil {
		return nil, windowsAdapter{}, fmt.Errorf("create Wintun adapter: %w", err)
	}
	luid := winipcfg.LUID(native.(*tun.NativeTun).LUID())
	guid, err := luid.GUID()
	if err != nil {
		return nil, windowsAdapter{}, errors.Join(err, native.Close())
	}
	adapter := windowsAdapter{guid: *guid, luid: luid}
	fail := func(err error) (tun.Device, windowsAdapter, error) {
		return nil, windowsAdapter{}, errors.Join(err, native.Close())
	}
	if slices.ContainsFunc(before, func(row windows.MibIfRow2) bool { return row.InterfaceGuid == *guid }) {
		return fail(fmt.Errorf("%w: Wintun returned an existing interface GUID", errWindowsAdapterConflict))
	}
	if err := adapter.waitForAlias(stagingName); err != nil {
		return fail(err)
	}
	if err := renameWindowsAdapter(*guid, endpointInterfaceName); err != nil {
		return fail(err)
	}
	if err := adapter.waitForAlias(endpointInterfaceName); err != nil {
		return fail(err)
	}
	record.Actual = *guid
	if err := writeWindowsState(system.adapterRecordPath(), record); err != nil {
		return fail(err)
	}
	return native, adapter, nil
}

func checkWindowsAdapterPreflight(rows []windows.MibIfRow2, record windowsAdapterRecord, staging string) error {
	for _, row := range rows {
		alias := windows.UTF16ToString(row.Alias[:])
		if strings.EqualFold(alias, endpointInterfaceName) || strings.EqualFold(alias, staging) ||
			row.InterfaceGuid == record.Requested ||
			(record.Actual != emptyWindowsGUID && row.InterfaceGuid == record.Actual) {
			return fmt.Errorf("%w: existing interface %s", errWindowsAdapterConflict, row.InterfaceGuid)
		}
	}
	return nil
}

func renameWindowsAdapter(guid windows.GUID, name string) error {
	if err := windowsRenameConnection.Find(); err != nil {
		return fmt.Errorf("load GUID-scoped adapter rename: %w", err)
	}
	wide, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	result, _, _ := windowsRenameConnection.Call(uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(wide)))
	switch status := windows.Errno(result); status {
	case windows.ERROR_SUCCESS:
		return nil
	case windows.ERROR_DUP_NAME, windows.ERROR_ALREADY_EXISTS:
		return errWindowsAdapterConflict
	default:
		return fmt.Errorf("set Soha interface alias: %w", status)
	}
}

func (adapter windowsAdapter) interfaceRow(alias string) (*winipcfg.MibIfRow2, error) {
	luid, err := winipcfg.LUIDFromGUID(&adapter.guid)
	if err != nil || luid != adapter.luid {
		return nil, errors.New("the Wintun interface GUID or LUID changed")
	}
	row, err := luid.Interface()
	if err != nil {
		return nil, fmt.Errorf("read Wintun interface: %w", err)
	}
	if !adapter.matchesInterface(row) || !strings.EqualFold(row.Alias(), alias) {
		return nil, errors.New("the Wintun interface identity or alias changed")
	}
	return row, nil
}

func (adapter windowsAdapter) matchesInterface(row *winipcfg.MibIfRow2) bool {
	return row.InterfaceGUID == adapter.guid && row.InterfaceLUID == adapter.luid
}

func (adapter windowsAdapter) waitForAlias(alias string) error {
	for tries := 0; tries < 20; tries++ {
		_, err := adapter.interfaceRow(alias)
		if err == nil {
			return nil
		}
		if tries == 19 {
			return err
		}
		time.Sleep(wireGuardPollPeriod)
	}
	return errors.New("the Windows VPN alias did not converge")
}

func windowsAdapterTable() ([]windows.MibIfRow2, error) {
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(0, &table); err != nil {
		return nil, err
	}
	if table == nil {
		return nil, errors.New("complete Windows interface table unavailable")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > 65536 {
		return nil, errors.New("the Windows interface table exceeds bound")
	}
	return slices.Clone(unsafe.Slice(&table.Table[0], table.NumEntries)), nil
}

func waitWindowsAdapterGone(guid windows.GUID) error {
	for tries := 0; tries < 25; tries++ {
		rows, err := windowsAdapterTable()
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(rows, func(row windows.MibIfRow2) bool { return row.InterfaceGuid == guid }) {
			return nil
		}
		time.Sleep(wireGuardPollPeriod)
	}
	return errors.New("the Windows VPN interface did not disappear after closing")
}

var windowsIPFamilies = [...]winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6}

func (adapter windowsAdapter) configure(plan TunnelPlan) error {
	addresses := make([]netip.Prefix, 0, len(plan.Addresses))
	for _, raw := range plan.Addresses {
		address, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		addresses = append(addresses, address)
	}
	routes := make([]*winipcfg.RouteData, 0, len(plan.Routes))
	for _, raw := range plan.Routes {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		hop := netip.IPv6Unspecified()
		if prefix.Addr().Is4() {
			hop = netip.IPv4Unspecified()
		}
		routes = append(routes, &winipcfg.RouteData{Destination: prefix, NextHop: hop})
	}
	dns := make([]netip.Addr, 0, len(plan.DNSServers))
	for _, raw := range plan.DNSServers {
		address, err := netip.ParseAddr(raw)
		if err != nil {
			return err
		}
		dns = append(dns, address)
	}
	for _, family := range windowsIPFamilies {
		if _, err := adapter.interfaceRow(endpointInterfaceName); err != nil {
			return err
		}
		row, err := adapter.luid.IPInterface(family)
		if err != nil {
			return fmt.Errorf("read Windows VPN IP interface: %w", err)
		}
		row.NLMTU = uint32(plan.MTU)
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		row.DadTransmits = 0
		row.ManagedAddressConfigurationSupported = false
		row.OtherStatefulConfigurationSupported = false
		if err := row.Set(); err != nil {
			return fmt.Errorf("set Windows VPN MTU and IP interface settings: %w", err)
		}
	}
	if _, err := adapter.interfaceRow(endpointInterfaceName); err != nil {
		return err
	}
	if err := adapter.luid.SetRoutes(routes); err != nil {
		return fmt.Errorf("set Windows VPN routes: %w", err)
	}
	if err := adapter.luid.SetIPAddresses(addresses); err != nil {
		return fmt.Errorf("set Windows VPN addresses: %w", err)
	}
	for _, family := range windowsIPFamilies {
		if _, err := adapter.interfaceRow(endpointInterfaceName); err != nil {
			return err
		}
		if err := adapter.luid.SetDNS(family, dns, nil); err != nil {
			return fmt.Errorf("set Windows VPN DNS: %w", err)
		}
	}
	return nil
}

func (adapter windowsAdapter) readback(state TunnelReadback, needNativeInterface bool, defaults []string) (TunnelReadback, nativeInterface, error) {
	row, err := adapter.interfaceRow(endpointInterfaceName)
	if err != nil {
		return TunnelReadback{}, nativeInterface{}, err
	}
	if row.OperStatus != winipcfg.IfOperStatusUp {
		return TunnelReadback{}, nativeInterface{}, errors.New("the Wintun interface is not operational")
	}
	for _, family := range windowsIPFamilies {
		ip, err := adapter.luid.IPInterface(family)
		if err != nil {
			return TunnelReadback{}, nativeInterface{}, fmt.Errorf("read Windows VPN MTU: %w", err)
		}
		state.MTU, err = adapter.readIPMTU(ip, row.InterfaceIndex, state.MTU)
		if err != nil {
			return TunnelReadback{}, nativeInterface{}, err
		}
	}

	addrs, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return TunnelReadback{}, nativeInterface{}, fmt.Errorf("read Windows VPN unicast addresses: %w", err)
	}
	state.Addresses = []string{}
	for _, addr := range addrs {
		ip := addr.Address.Addr()
		if addr.InterfaceLUID == adapter.luid && ip.IsGlobalUnicast() && !ip.Is4In6() {
			bits := int(addr.OnLinkPrefixLength)
			if bits > ip.BitLen() {
				return TunnelReadback{}, nativeInterface{}, errors.New("invalid Windows VPN prefix length")
			}
			state.Addresses = append(state.Addresses, netip.PrefixFrom(ip, bits).String())
		}
	}
	slices.Sort(state.Addresses)
	if err := rejectWindowsForeignRoutes(adapter.luid, state.Routes, defaults); err != nil {
		return TunnelReadback{}, nativeInterface{}, err
	}
	if err := verifyInterfaceRoutes(adapter.luid, state.Routes, state.Addresses); err != nil {
		return TunnelReadback{}, nativeInterface{}, err
	}

	dns, err := adapter.luid.DNS()
	if err != nil {
		return TunnelReadback{}, nativeInterface{}, fmt.Errorf("read Windows VPN DNS: %w", err)
	}
	state.DNSServers = []string{}
	for _, server := range dns {
		server = server.Unmap()
		if server.IsGlobalUnicast() || server.IsLoopback() {
			state.DNSServers = append(state.DNSServers, server.String())
		}
	}
	slices.Sort(state.DNSServers)
	state.DNSServers = slices.Compact(state.DNSServers)
	if _, err := adapter.interfaceRow(endpointInterfaceName); err != nil {
		return TunnelReadback{}, nativeInterface{}, err
	}
	if !needNativeInterface {
		return state, nativeInterface{}, nil
	}

	// Native DNS proof uses the Task137 snapshot representation, including link-local addresses.
	ifaces, _, err := winNativeAdapters()
	if err != nil {
		return TunnelReadback{}, nativeInterface{}, err
	}
	for _, iface := range ifaces {
		if iface.ID == adapter.guid.String() && iface.Index == row.InterfaceIndex && iface.Name == endpointInterfaceName {
			return state, iface, nil
		}
	}
	return TunnelReadback{}, nativeInterface{}, errors.New("WG stable interface identity unavailable")
}

func (adapter windowsAdapter) readIPMTU(ip *winipcfg.MibIPInterfaceRow, index uint32, otherFamilyMTU int) (int, error) {
	if ip.InterfaceLUID != adapter.luid || ip.InterfaceIndex != index || ip.NLMTU == 0 ||
		(otherFamilyMTU != 0 && int(ip.NLMTU) != otherFamilyMTU) {
		return 0, errors.New("the Windows VPN IPv4 and IPv6 MTU or identity differ")
	}
	return int(ip.NLMTU), nil
}
