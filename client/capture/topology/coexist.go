package topology

import (
	"fmt"
	"net/netip"
	"strings"
)

// CheckSharedSlot is about the requested Windows identity, not a profile
// alias. It never opens or removes an observed interface.
func CheckSharedSlot(name string, rows []Adapter) error {
	guid, err := SharedGUID(name)
	if err != nil {
		return err
	}
	for _, a := range rows {
		if strings.EqualFold(a.Name, name) || strings.EqualFold(strings.Trim(a.Guid, "{}"), strings.Trim(guid, "{}")) {
			return fmt.Errorf("shared adapter identity is in use on ifIndex %d; stop the owning session or run Recover", a.Index)
		}
	}
	return nil
}

// PrivateClaims contains just the requested resources, never the general
// catch-all capture routes or a list of process / interface names.
type PrivateClaims struct {
	own       uint64
	addresses map[netip.Addr]bool
	routes    map[netip.Prefix]bool
}

func NewPrivateClaims(own uint64, addresses, routes []netip.Prefix) PrivateClaims {
	c := PrivateClaims{own, make(map[netip.Addr]bool), make(map[netip.Prefix]bool)}
	for _, p := range addresses {
		c.addresses[p.Addr().Unmap()] = true
	}
	for _, p := range routes {
		c.routes[p.Masked()] = true
	}
	return c
}

func (c PrivateClaims) CheckAddress(rows map[uint64]InterfaceRow, luid uint64, index uint32, ip netip.Addr) error {
	if !c.addresses[ip.Unmap()] {
		return nil
	}
	return c.checkOwner(rows, luid, index, "address")
}

func (c PrivateClaims) CheckRoute(rows map[uint64]InterfaceRow, luid uint64, index uint32, prefix netip.Prefix) error {
	if !c.routes[prefix.Masked()] {
		return nil
	}
	return c.checkOwner(rows, luid, index, "route")
}

// Down rows are not live competition; no permission to touch them follows.
// If an IP row has no stable matching interface, do not assume it is down.
func (c PrivateClaims) checkOwner(rows map[uint64]InterfaceRow, luid uint64, index uint32, kind string) error {
	r, ok := rows[luid]
	if !ok || index == 0 || luid == 0 || r.Index != index || r.LUID != luid {
		return fmt.Errorf("cannot verify interface for private %s on ifIndex %d; refresh network status and retry", kind, index)
	}
	if luid != c.own && !r.Down {
		return fmt.Errorf("private %s conflict on ifIndex %d; stop the conflicting connection in its own client or change its network settings", kind, index)
	}
	return nil
}
