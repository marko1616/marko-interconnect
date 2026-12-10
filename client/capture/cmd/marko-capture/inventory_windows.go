//go:build with_gvisor && windows

package main

import (
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"marko.local/capture/topology"
)

const (
	ifMaxStringSize        = 256
	ifMaxPhysAddressLength = 32
	iaosfHardwareInterface = 1 << 0
	ifOperStatusUp         = 1
	ifOperStatusNotPresent = 6
)

// Layouts match Windows netioapi.h on amd64 (verified against WireGuard winipcfg types_64.go).
type rawSockaddrInet struct {
	Family uint16
	Data   [26]byte
}

func (r *rawSockaddrInet) addr() netip.Addr {
	switch r.Family {
	case windows.AF_INET:
		a := (*windows.RawSockaddrInet4)(unsafe.Pointer(r))
		return netip.AddrFrom4(a.Addr)
	case windows.AF_INET6:
		a := (*windows.RawSockaddrInet6)(unsafe.Pointer(r))
		return netip.AddrFrom16(a.Addr)
	default:
		return netip.Addr{}
	}
}

type ipAddressPrefix struct {
	RawPrefix    rawSockaddrInet
	PrefixLength uint8
	_            [2]byte
}

func (p *ipAddressPrefix) prefix() netip.Prefix {
	addr := p.RawPrefix.addr()
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr, int(p.PrefixLength))
}

type mibIfRow2 struct {
	InterfaceLUID               uint64
	InterfaceIndex              uint32
	InterfaceGUID               windows.GUID
	Alias                       [ifMaxStringSize + 1]uint16
	Description                 [ifMaxStringSize + 1]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [ifMaxPhysAddressLength]byte
	PermanentPhysicalAddress    [ifMaxPhysAddressLength]byte
	MTU                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGUID                 windows.GUID
	ConnectionType              uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

type mibIfTable2 struct {
	NumEntries uint32
	Table      [1]mibIfRow2
}

type mibUnicastIPAddressRow struct {
	Address            rawSockaddrInet
	InterfaceLUID      uint64
	InterfaceIndex     uint32
	PrefixOrigin       uint32
	SuffixOrigin       uint32
	ValidLifetime      uint32
	PreferredLifetime  uint32
	OnLinkPrefixLength uint8
	SkipAsSource       bool
	DadState           uint32
	ScopeID            uint32
	CreationTimeStamp  int64
}

type mibUnicastIPAddressTable struct {
	NumEntries uint32
	Table      [1]mibUnicastIPAddressRow
}

type mibIPforwardRow2 struct {
	InterfaceLUID        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              rawSockaddrInet
	SitePrefixLength     uint8
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             bool
	AutoconfigureAddress bool
	Publish              bool
	Immortal             bool
	Age                  uint32
	Origin               uint32
}

type mibIPforwardTable2 struct {
	NumEntries uint32
	Table      [1]mibIPforwardRow2
}

type mibIfStackRow struct {
	HigherLayerInterfaceIndex uint32
	LowerLayerInterfaceIndex  uint32
}

type mibIfStackTable struct {
	NumEntries uint32
	Table      [1]mibIfStackRow
}

var (
	modIphlpapi                        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIfTable2                    = modIphlpapi.NewProc("GetIfTable2")
	procGetUnicastIPAddressTable       = modIphlpapi.NewProc("GetUnicastIpAddressTable")
	procGetIPForwardTable2             = modIphlpapi.NewProc("GetIpForwardTable2")
	procGetIfStackTable                = modIphlpapi.NewProc("GetIfStackTable")
	procFreeMibTable                   = modIphlpapi.NewProc("FreeMibTable")
	procInitializeUnicastIPAddress     = modIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIPAddressEntry    = modIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procInitializeIPForwardEntry       = modIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIPForwardEntry2          = modIphlpapi.NewProc("CreateIpForwardEntry2")
	procConvertInterfaceLuidToGuid     = modIphlpapi.NewProc("ConvertInterfaceLuidToGuid")
	procSetInterfaceDnsSettings        = modIphlpapi.NewProc("SetInterfaceDnsSettings")
)

type dnsInterfaceSettings struct {
	Version             uint32
	_                   [4]byte
	Flags               uint64
	Domain              *uint16
	NameServer          *uint16
	SearchList          *uint16
	RegistrationEnabled uint32
	RegisterAdapterName uint32
	EnableLLMNR         uint32
	QueryAdapterName    uint32
	ProfileNameServer   *uint16
}

const (
	dnsInterfaceSettingsVersion1   = 1
	dnsInterfaceSettingsFlagIPv6   = 0x0001
	dnsInterfaceSettingsFlagServer = 0x0002
)

func (r *rawSockaddrInet) setAddr(ip netip.Addr) {
	*r = rawSockaddrInet{}
	if ip.Is4() {
		a := (*windows.RawSockaddrInet4)(unsafe.Pointer(r))
		a.Family = windows.AF_INET
		a.Addr = ip.As4()
	} else if ip.Is6() {
		a := (*windows.RawSockaddrInet6)(unsafe.Pointer(r))
		a.Family = windows.AF_INET6
		a.Addr = ip.As16()
	}
}

func addUnicastAddr(luid uint64, prefix netip.Prefix) error {
	var row mibUnicastIPAddressRow
	_, _, _ = syscall.SyscallN(procInitializeUnicastIPAddress.Addr(), uintptr(unsafe.Pointer(&row)))
	row.InterfaceLUID = luid
	row.Address.setAddr(prefix.Addr())
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	row.DadState = 4 // IpDadStatePreferred
	r, _, _ := syscall.SyscallN(procCreateUnicastIPAddressEntry.Addr(), uintptr(unsafe.Pointer(&row)))
	runtime.KeepAlive(&row)
	if r != 0 && syscall.Errno(r) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return fmt.Errorf("CreateUnicastIpAddressEntry(%s): %w", prefix, syscall.Errno(r))
	}
	return nil
}

func addRouteEntry(luid uint64, prefix netip.Prefix) error {
	var row mibIPforwardRow2
	_, _, _ = syscall.SyscallN(procInitializeIPForwardEntry.Addr(), uintptr(unsafe.Pointer(&row)))
	row.InterfaceLUID = luid
	row.DestinationPrefix.RawPrefix.setAddr(prefix.Addr())
	row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
	if prefix.Addr().Is6() {
		row.NextHop.setAddr(netip.IPv6Unspecified())
	} else {
		row.NextHop.setAddr(netip.IPv4Unspecified())
	}
	row.Metric = 0
	r, _, _ := syscall.SyscallN(procCreateIPForwardEntry2.Addr(), uintptr(unsafe.Pointer(&row)))
	runtime.KeepAlive(&row)
	if r != 0 && syscall.Errno(r) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return fmt.Errorf("CreateIpForwardEntry2(%s): %w", prefix, syscall.Errno(r))
	}
	return nil
}

func luidToGUID(luid uint64) (windows.GUID, error) {
	var guid windows.GUID
	r, _, _ := syscall.SyscallN(procConvertInterfaceLuidToGuid.Addr(), uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&guid)))
	runtime.KeepAlive(&luid)
	runtime.KeepAlive(&guid)
	if r != 0 {
		return windows.GUID{}, fmt.Errorf("ConvertInterfaceLuidToGuid: %w", syscall.Errno(r))
	}
	return guid, nil
}

func setAdapterDNS(luid uint64, ipv6 bool, server string) error {
	guid, err := luidToGUID(luid)
	if err != nil {
		return err
	}
	ns, err := windows.UTF16PtrFromString(server)
	if err != nil {
		return err
	}
	flags := uint64(dnsInterfaceSettingsFlagServer)
	if ipv6 {
		flags |= dnsInterfaceSettingsFlagIPv6
	}
	settings := dnsInterfaceSettings{
		Version:    dnsInterfaceSettingsVersion1,
		Flags:      flags,
		NameServer: ns,
	}
	var r uintptr
	switch runtime.GOARCH {
	case "amd64":
		r, _, _ = syscall.SyscallN(procSetInterfaceDnsSettings.Addr(), uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&settings)))
	case "arm64":
		words := (*[2]uintptr)(unsafe.Pointer(&guid))
		r, _, _ = syscall.SyscallN(procSetInterfaceDnsSettings.Addr(), words[0], words[1], uintptr(unsafe.Pointer(&settings)))
	default:
		words := (*[4]uintptr)(unsafe.Pointer(&guid))
		r, _, _ = syscall.SyscallN(procSetInterfaceDnsSettings.Addr(), words[0], words[1], words[2], words[3], uintptr(unsafe.Pointer(&settings)))
	}
	runtime.KeepAlive(ns)
	runtime.KeepAlive(&guid)
	runtime.KeepAlive(&settings)
	if r != 0 {
		return fmt.Errorf("SetInterfaceDnsSettings(%s): %w", server, syscall.Errno(r))
	}
	return nil
}

func configureAdapterIPAndRoutes(luid uint64, routes []netip.Prefix, v4, v6 bool) error {
	if v4 {
		if err := addUnicastAddr(luid, netip.MustParsePrefix("172.31.255.1/30")); err != nil {
			return err
		}
		if err := setAdapterDNS(luid, false, "172.31.255.2"); err != nil {
			return err
		}
	}
	if v6 {
		if err := addUnicastAddr(luid, netip.MustParsePrefix("fd7a:6d61:726b:ffff::1/126")); err != nil {
			return err
		}
		if err := setAdapterDNS(luid, true, "fd7a:6d61:726b:ffff::2"); err != nil {
			return err
		}
	}
	for _, p := range routes {
		if err := addRouteEntry(luid, p); err != nil {
			return err
		}
	}
	return nil
}

func readComponentMap() map[string]string {
	out := map[string]string{}
	const classKey = `SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}`
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, classKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return out
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return out
	}
	for _, sub := range names {
		k, err := registry.OpenKey(root, sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		guid, _, errG := k.GetStringValue("NetCfgInstanceId")
		comp, _, errC := k.GetStringValue("ComponentId")
		k.Close()
		if errG == nil && errC == nil && guid != "" {
			out[strings.ToLower(strings.TrimSpace(guid))] = strings.TrimSpace(comp)
		}
	}
	return out
}

func collectNativeInventory() (*topologyReport, error) {
	var ifTbl *mibIfTable2
	if r, _, _ := syscall.SyscallN(procGetIfTable2.Addr(), uintptr(unsafe.Pointer(&ifTbl))); r != 0 {
		return nil, fmt.Errorf("GetIfTable2: %w", syscall.Errno(r))
	}
	defer syscall.SyscallN(procFreeMibTable.Addr(), uintptr(unsafe.Pointer(ifTbl)))
	var ifRows []mibIfRow2
	if ifTbl != nil && ifTbl.NumEntries > 0 {
		ifRows = unsafe.Slice(&ifTbl.Table[0], int(ifTbl.NumEntries))
	}

	var addrTbl *mibUnicastIPAddressTable
	if r, _, _ := syscall.SyscallN(procGetUnicastIPAddressTable.Addr(), uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&addrTbl))); r != 0 {
		return nil, fmt.Errorf("GetUnicastIpAddressTable: %w", syscall.Errno(r))
	}
	defer syscall.SyscallN(procFreeMibTable.Addr(), uintptr(unsafe.Pointer(addrTbl)))
	var addrRows []mibUnicastIPAddressRow
	if addrTbl != nil && addrTbl.NumEntries > 0 {
		addrRows = unsafe.Slice(&addrTbl.Table[0], int(addrTbl.NumEntries))
	}

	var routeTbl *mibIPforwardTable2
	if r, _, _ := syscall.SyscallN(procGetIPForwardTable2.Addr(), uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&routeTbl))); r != 0 {
		return nil, fmt.Errorf("GetIpForwardTable2: %w", syscall.Errno(r))
	}
	defer syscall.SyscallN(procFreeMibTable.Addr(), uintptr(unsafe.Pointer(routeTbl)))
	var routeRows []mibIPforwardRow2
	if routeTbl != nil && routeTbl.NumEntries > 0 {
		routeRows = unsafe.Slice(&routeTbl.Table[0], int(routeTbl.NumEntries))
	}

	var stackTbl *mibIfStackTable
	if r, _, _ := syscall.SyscallN(procGetIfStackTable.Addr(), uintptr(unsafe.Pointer(&stackTbl))); r != 0 {
		return nil, fmt.Errorf("GetIfStackTable: %w", syscall.Errno(r))
	}
	defer syscall.SyscallN(procFreeMibTable.Addr(), uintptr(unsafe.Pointer(stackTbl)))
	var stackRows []mibIfStackRow
	if stackTbl != nil && stackTbl.NumEntries > 0 {
		stackRows = unsafe.Slice(&stackTbl.Table[0], int(stackTbl.NumEntries))
	}

	lowerByHigher := map[uint32][]uint32{}
	for _, s := range stackRows {
		if s.HigherLayerInterfaceIndex != 0 && s.LowerLayerInterfaceIndex != 0 {
			lowerByHigher[s.HigherLayerInterfaceIndex] = append(lowerByHigher[s.HigherLayerInterfaceIndex], s.LowerLayerInterfaceIndex)
		}
	}

	presentAliasByIndex := make(map[uint32]string, len(ifRows))
	upByIndex := make(map[uint32]bool, len(ifRows))
	for i := range ifRows {
		row := &ifRows[i]
		if row.InterfaceIndex == 0 {
			continue
		}
		if (row.InterfaceAndOperStatusFlags & (1 << 1)) != 0 {
			continue
		}
		if row.OperStatus == ifOperStatusNotPresent {
			continue
		}
		presentAliasByIndex[row.InterfaceIndex] = windows.UTF16ToString(row.Alias[:])
		upByIndex[row.InterfaceIndex] = row.OperStatus == ifOperStatusUp
	}

	hasV4Addr := map[uint32]bool{}
	hasV6Addr := map[uint32]bool{}
	collisionSet := map[string]bool{}
	for i := range addrRows {
		row := &addrRows[i]
		name, present := presentAliasByIndex[row.InterfaceIndex]
		if !present {
			continue
		}
		ip := row.Address.addr()
		if !ip.IsValid() {
			continue
		}
		if upByIndex[row.InterfaceIndex] && topology.IsCollisionAddress(ip) {
			if name != "" {
				collisionSet[name] = true
			}
		}
		if row.Address.Family == windows.AF_INET && topology.ValidUsableAddress(ip, false, row.DadState) {
			hasV4Addr[row.InterfaceIndex] = true
		} else if row.Address.Family == windows.AF_INET6 && topology.ValidUsableAddress(ip, true, row.DadState) {
			hasV6Addr[row.InterfaceIndex] = true
		}
	}

	hasV4Route := map[uint32]bool{}
	hasV6Route := map[uint32]bool{}
	for i := range routeRows {
		row := &routeRows[i]
		pfx := row.DestinationPrefix.prefix()
		nh := row.NextHop.addr()
		if topology.IsDefaultRoute(pfx, nh, false) {
			hasV4Route[row.InterfaceIndex] = true
		} else if topology.IsDefaultRoute(pfx, nh, true) {
			hasV6Route[row.InterfaceIndex] = true
		}
	}

	components := readComponentMap()
	evidence := make([]topology.AdapterEvidence, 0, len(ifRows))
	stale := make([]string, 0)
	for i := range ifRows {
		row := &ifRows[i]
		if row.InterfaceIndex == 0 {
			continue
		}
		name := windows.UTF16ToString(row.Alias[:])
		guid := row.InterfaceGUID.String()
		comp := components[strings.ToLower(guid)]
		// Skip NDIS filter pseudo-interfaces and non-present phantom entries
		// (matching MSFT_NetAdapter / Get-NetAdapter visibility).
		if (row.InterfaceAndOperStatusFlags & (1 << 1)) != 0 {
			continue
		}
		if row.OperStatus == ifOperStatusNotPresent {
			continue
		}
		if topology.IsStaleAdapter(name) {
			stale = append(stale, name)
		}
		lower := lowerByHigher[row.InterfaceIndex]
		if lower == nil {
			lower = []uint32{}
		}
		evidence = append(evidence, topology.AdapterEvidence{
			Name:          name,
			Index:         row.InterfaceIndex,
			Guid:          guid,
			Component:     comp,
			InterfaceType: row.Type,
			Physical:      (row.InterfaceAndOperStatusFlags & iaosfHardwareInterface) != 0,
			Up:            row.OperStatus == ifOperStatusUp,
			IPv4:          hasV4Addr[row.InterfaceIndex] && hasV4Route[row.InterfaceIndex],
			IPv6:          hasV6Addr[row.InterfaceIndex] && hasV6Route[row.InterfaceIndex],
			Lower:         lower,
		})
	}

	adapters, associations, mgmtCount := topology.BuildAdapters(evidence)
	collision := make([]string, 0, len(collisionSet))
	for name := range collisionSet {
		collision = append(collision, name)
	}
	sort.Strings(collision)

	elevated := windows.GetCurrentProcessToken().IsElevated()
	report := &topologyReport{
		Probe: probeEvidence{
			Elevated:           &elevated,
			HyperV:             "native-iphlpapi-stack",
			ExternalSwitches:   nil,
			ManagementAdapters: mgmtCount,
			Associations:       associations,
		},
		Adapters:  adapters,
		Stale:     stale,
		Collision: collision,
		Warnings:  []string{},
	}
	return report, nil
}
