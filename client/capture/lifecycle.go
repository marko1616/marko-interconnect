//go:build with_gvisor

package capture

import (
	"errors"
	"fmt"
	"net/netip"
)

// Ownership is an opaque backend receipt. A backend may only return one for
// state that its create call actually installed, never for an existing row.
type Ownership interface{ Remove() error }

type CapturePlan struct {
	Routes []netip.Prefix
	Bypass []netip.Prefix // Private WG networks and pinned physical outer endpoints.
}

// PolicyBackend must install its guard transactionally, independently of the
// ring and dialer. Guard removal must not touch third-party rules.
type PolicyBackend interface {
	InstallGuard(CapturePlan) (Ownership, error)
	AddRoute(netip.Prefix) (Ownership, error)
}

type ActivePolicy struct {
	guard  Ownership
	routes []Ownership
}

func (p CapturePlan) validate() error {
	if len(p.Routes) == 0 || len(p.Bypass) == 0 {
		return errors.New("explicit routes and bypasses required")
	}
	for _, b := range p.Bypass {
		if !b.IsValid() {
			return errors.New("invalid bypass prefix")
		}
	}
	for i, r := range p.Routes {
		if !r.IsValid() || r != r.Masked() || r.Bits() == 0 {
			return errors.New("invalid or default capture route")
		}
		for _, b := range p.Bypass {
			if r.Overlaps(b) {
				return fmt.Errorf("capture route overlaps bypass: %s", r)
			}
		}
		for _, other := range p.Routes[:i] {
			if r.Overlaps(other) {
				return errors.New("overlapping capture routes")
			}
		}
	}
	return nil
}

// Activate returns a non-nil policy on incomplete rollback. The caller
// retains ownership and may retry Stop; do not discard that receipt.
func Activate(b PolicyBackend, p CapturePlan) (*ActivePolicy, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	guard, err := b.InstallGuard(p)
	if err != nil {
		return nil, err
	}
	if guard == nil {
		return nil, errors.New("guard ownership missing")
	}
	active := &ActivePolicy{guard: guard}
	for _, route := range p.Routes {
		owns, err := b.AddRoute(route)
		if err == nil && owns == nil {
			err = errors.New("route ownership missing")
		}
		if err != nil {
			if cleanup := active.Stop(); cleanup != nil {
				return active, errors.Join(err, cleanup)
			}
			return nil, err
		}
		active.routes = append(active.routes, owns)
	}
	return active, nil
}

// Worker failure deliberately does not remove the guard. Recovery or explicit
// stop is a separate operation from losing either child.
func (a *ActivePolicy) WorkerFailed() error {
	return errors.New("worker failed; capture guard retained")
}

func (a *ActivePolicy) Stop() error {
	for len(a.routes) > 0 {
		i := len(a.routes) - 1
		if err := a.routes[i].Remove(); err != nil {
			return err
		}
		a.routes = a.routes[:i]
	}
	if a.guard == nil {
		return nil
	}
	if err := a.guard.Remove(); err != nil {
		return err
	}
	a.guard = nil
	return nil
}
