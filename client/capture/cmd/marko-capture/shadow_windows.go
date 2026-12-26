//go:build with_gvisor && windows

package main

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"marko.local/capture/topology"
)

// Limit concurrent historical interface rows, not the number of starts.
const shadowLimit = 4

// Caller holds the name reservation throughout both samples. Never infer
// absence from a failed query, a filtered topology report or an ifIndex alone.
func releaseSample(name string) (topology.ShadowProof, error) {
	var none topology.ShadowProof
	guid, err := topology.SharedGUID(name)
	if err != nil {
		return none, err
	}
	table, err := ip.GetIfTable2Ex(ip.MibIfEntryNormal)
	if err != nil {
		return none, fmt.Errorf("read interface table: %w", err)
	}
	var target ip.LUID
	var index uint32
	var rows []topology.InterfaceRow
	var adapters []topology.Adapter
	for _, r := range table {
		alias, g := r.Alias(), r.InterfaceGUID.String()
		rows = append(rows, topology.InterfaceRow{Name: alias, GUID: g, LUID: uint64(r.InterfaceLUID), Index: r.InterfaceIndex, Down: r.OperStatus == 2})
		if strings.EqualFold(guid, g) || strings.EqualFold(name, alias) {
			adapters = append(adapters, topology.Adapter{Name: alias, Guid: g, Index: r.InterfaceIndex, Up: r.OperStatus == 1})
			if !strings.EqualFold(guid, g) || !strings.EqualFold(name, alias) || r.OperStatus != 2 || r.InterfaceLUID == 0 || r.InterfaceIndex == 0 || target != 0 {
				return none, fmt.Errorf("interface still visible or identity changed (GUID=%s ifIndex=%d oper=%d)", g, r.InterfaceIndex, r.OperStatus)
			}
			target = r.InterfaceLUID
			index = r.InterfaceIndex
		}
	}
	devices, exact, err := enumerateWintunPnPDevices(pinnedWintunID(name))
	if err != nil {
		return none, err
	}
	if target == 0 {
		if exact == "opened" {
			matched := false
			for _, d := range devices {
				matched = matched || strings.EqualFold(d.InstanceID, pinnedWintunID(name))
			}
			if !matched {
				return none, fmt.Errorf("incomplete PnP identity for %s", name)
			}
		}
		return none, topology.CheckRelease(name, adapters, devices)
	}
	if err := stackGone(target, index); err != nil {
		return none, err
	}
	p, ok := (topology.ShadowSample{Name: name, Rows: rows, Exact: exact, Devices: devices, StackEmpty: true}).Prove()
	if !ok {
		return none, fmt.Errorf("interface still visible; no stable detach evidence (GUID=%s ifIndex=%d exact=%s)", guid, index, exact)
	}
	return p, nil
}

func stackGone(target ip.LUID, index uint32) error {
	interfaces, err := ip.GetIPInterfaceTable(windows.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("read IP interfaces: %w", err)
	}
	for _, r := range interfaces {
		if r.InterfaceLUID == target || r.InterfaceIndex == index {
			return fmt.Errorf("IP interface remains on ifIndex %d", index)
		}
	}
	addresses, err := ip.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("read addresses: %w", err)
	}
	for _, r := range addresses {
		if topology.IsCollisionAddress(r.Address.Addr()) {
			return fmt.Errorf("capture address collision on ifIndex %d", r.InterfaceIndex)
		}
		if r.InterfaceLUID == target || r.InterfaceIndex == index {
			return fmt.Errorf("address remains on ifIndex %d", index)
		}
	}
	routes, err := ip.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("read routes: %w", err)
	}
	for _, r := range routes {
		if r.InterfaceLUID == target || r.InterfaceIndex == index {
			return fmt.Errorf("route remains on ifIndex %d", index)
		}
	}
	dns, err := target.DNS()
	if err != nil {
		return fmt.Errorf("read adapter DNS: %w", err)
	}
	if len(dns) != 0 {
		return fmt.Errorf("DNS remains on ifIndex %d", index)
	}
	return nil
}

// Inventory classification is read-only and transient. A different helper
// independently repeats it before opening a new device and before routing.
func (inv *topologyReport) classifyShadows(current string) {
	if len(inv.Collision) != 0 {
		return
	}
	keep := make([]string, 0, len(inv.Stale))
	for _, name := range inv.Stale {
		if strings.EqualFold(name, current) || len(inv.Detached) >= shadowLimit || !isShadow(name) {
			keep = append(keep, name)
		} else {
			inv.Detached = append(inv.Detached, name)
		}
	}
	inv.Stale = keep
}

func isShadow(name string) bool {
	if _, err := topology.SharedGUID(name); err != nil {
		return false
	}
	lease, err := reserveWG(name)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(lease)
	return shadowWhileReserved(name)
}

func shadowWhileReserved(name string) bool {
	first, err := releaseSample(name)
	if err != nil || !first.Stable(first) {
		return false
	}
	time.Sleep(150 * time.Millisecond)
	next, err := releaseSample(name)
	return err == nil && first.Stable(next)
}
