//go:build with_gvisor

package shared

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"marko.local/capture"
	"marko.local/capture/wgengine"
)

// Card only changes the interface created by this helper. No name-based
// lookup, flushing a family of routes, or reopening a previous device.
type Card interface {
	Address(netip.Prefix, bool) error
	Route(netip.Prefix, bool) error
	SkipSource(netip.Addr, bool) error
	DNS(v6 bool, server netip.Addr) error
	MTU(int) error
}

type Capture struct {
	Private    []netip.Prefix
	IPv4, IPv6 bool
}

type Overlay = wgengine.Network

var local4 = netip.MustParsePrefix("172.31.255.1/30")
var local6 = netip.MustParsePrefix("fd7a:6d61:726b:ffff::1/126")

type layout struct {
	addresses, routes []netip.Prefix
	skip              []netip.Addr
	dns               [2]netip.Addr
	mtu               int
}

func plan(c Capture, w Overlay) (layout, error) {
	l := layout{routes: slices.Clone(w.Routes), mtu: w.MTU}
	// Only AllowedIPs install routes. Otherwise Windows may create an
	// additional connected subnet and remove our reservation on WG stop.
	for _, a := range w.Addresses {
		l.addresses = append(l.addresses, netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
	}
	if l.mtu == 0 {
		l.mtu = 1500
	}
	for _, p := range append(slices.Clone(w.Routes), l.addresses...) {
		if !p.IsValid() || p.Overlaps(local4) || p.Overlaps(local6) {
			return layout{}, fmt.Errorf("WireGuard prefix %s conflicts with the capture network", p)
		}
	}
	if !c.IPv4 && !c.IPv6 {
		return l, nil
	}
	if len(w.Routes) > 0 {
		a, b := wgengine.Diff(c.Private, w.Routes)
		if len(a)+len(b) != 0 {
			return layout{}, errors.New("WireGuard private routes differ from capture; stop Forward, refresh both profiles and restart Forward")
		}
	}
	routes, err := capture.RoutePrefixes(c.Private, c.IPv4, c.IPv6)
	if err != nil {
		return layout{}, err
	}
	// Reserve each private route exactly once. A stopped WG is a drop on
	// this NIC, not a second chance to go through the general proxy.
	l.routes = append(routes, c.Private...)
	l.mtu = min(l.mtu, 1500)
	for i, local := range []netip.Prefix{local4, local6} {
		if (i == 0 && !c.IPv4) || (i == 1 && !c.IPv6) {
			continue
		}
		l.addresses = append(l.addresses, local)
		l.dns[i] = local.Addr().Next()
		// The OS must not source a peer-bound packet from the synthetic
		// capture address when an overlay address of that family exists.
		for _, a := range w.Addresses {
			if a.Addr().Is4() == local.Addr().Is4() {
				l.skip = append(l.skip, local.Addr())
				break
			}
		}
	}
	return l, nil
}

// CheckOverlay runs before applying peer deltas (including UAPI AllowedIPs).
func (f *Fabric) CheckOverlay(next Overlay) error {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, err := plan(f.capturePlan(), next)
	return err
}

type edit struct {
	name     string
	do, undo func() error
}

func (f *Fabric) change(c Capture, w Overlay) error {
	prev, err := plan(f.capturePlan(), f.overlay)
	if err != nil {
		return err
	}
	next, err := plan(c, w)
	if err != nil {
		return err
	}
	var edits []edit
	sys := f.card
	if prev.mtu != next.mtu {
		edits = append(edits, edit{"MTU", func() error { return sys.MTU(next.mtu) }, func() error { return sys.MTU(prev.mtu) }})
	}
	address := func(p netip.Prefix, on bool) edit {
		return edit{"address " + p.String(), func() error { return sys.Address(p, on) }, func() error { return sys.Address(p, !on) }}
	}
	route := func(p netip.Prefix, on bool) edit {
		return edit{"route " + p.String(), func() error { return sys.Route(p, on) }, func() error { return sys.Route(p, !on) }}
	}
	skip := func(a netip.Addr, on bool) edit {
		return edit{"source " + a.String(), func() error { return sys.SkipSource(a, on) }, func() error { return sys.SkipSource(a, !on) }}
	}
	oldA, newA := wgengine.Diff(prev.addresses, next.addresses)
	oldR, newR := wgengine.Diff(prev.routes, next.routes)
	oldS, newS := wgengine.Diff(prev.skip, next.skip)
	for _, p := range newA {
		edits = append(edits, address(p, true))
	}
	for _, a := range oldS {
		edits = append(edits, skip(a, false))
	}
	for _, a := range newS {
		edits = append(edits, skip(a, true))
	}
	for _, p := range newR {
		edits = append(edits, route(p, true))
	}
	for i, server := range next.dns {
		if prev.dns[i] != server {
			edits = append(edits, edit{"DNS", func() error { return sys.DNS(i == 1, server) }, func() error { return sys.DNS(i == 1, prev.dns[i]) }})
		}
	}
	for _, p := range oldR {
		edits = append(edits, route(p, false))
	}
	for _, p := range oldA {
		edits = append(edits, address(p, false))
	}
	for i, e := range edits {
		if err := e.do(); err != nil {
			var rollback error
			for j := i - 1; j >= 0; j-- {
				rollback = errors.Join(rollback, edits[j].undo())
			}
			if rollback != nil {
				f.fail(fmt.Errorf("shared adapter rollback failed: %w", rollback))
			}
			return fmt.Errorf("configure shared %s: %w", e.name, errors.Join(err, rollback))
		}
	}
	return nil
}
