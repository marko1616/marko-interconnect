package wgengine

import "net/netip"

// Network is the complete IP configuration of a WG port, never its keys.
// A shared adapter must apply it as a unit with the capture-side addresses.
type Network struct {
	Addresses, Routes []netip.Prefix
	MTU               int
}

func (s *Spec) Network() Network {
	return Network{s.Interface.Addresses, s.Routes(), s.Interface.MTU}
}

type IndependentAdapter interface {
	AddAddress(netip.Prefix) error
	DeleteAddress(netip.Prefix) error
	AddRoute(netip.Prefix) error
	DeleteRoute(netip.Prefix) error
	SetMTU(int) error
}

// ConfigureIndependent retains the existing in-place service update order.
func ConfigureIndependent(adapter IndependentAdapter, before, after Network) error {
	if before.MTU != after.MTU {
		if err := adapter.SetMTU(after.MTU); err != nil {
			return err
		}
	}
	removedAddr, addedAddr := Diff(before.Addresses, after.Addresses)
	removedRoute, addedRoute := Diff(before.Routes, after.Routes)
	for _, step := range []func() error{
		func() error { return eachPrefix(addedAddr, adapter.AddAddress) },
		func() error { return eachPrefix(addedRoute, adapter.AddRoute) },
		func() error { return eachPrefix(removedRoute, adapter.DeleteRoute) },
		func() error { return eachPrefix(removedAddr, adapter.DeleteAddress) },
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}
