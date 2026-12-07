//go:build with_gvisor

package capture

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

type simulatedPolicy struct {
	calls      []string
	failAdd    string
	failRemove string
}
type receipt struct {
	sim  *simulatedPolicy
	name string
}

func (r receipt) Remove() error {
	r.sim.calls = append(r.sim.calls, "remove "+r.name)
	if r.sim.failRemove == r.name {
		return errors.New("remove rejected")
	}
	return nil
}
func (s *simulatedPolicy) InstallGuard(CapturePlan) (Ownership, error) {
	s.calls = append(s.calls, "install guard")
	return receipt{s, "guard"}, nil
}
func (s *simulatedPolicy) AddRoute(p netip.Prefix) (Ownership, error) {
	name := p.String()
	s.calls = append(s.calls, "install "+name)
	if s.failAdd == name {
		return nil, errors.New("route exists")
	}
	return receipt{s, name}, nil
}
func TestCaptureLifecycle(t *testing.T) {
	a := "192.0.2.0/24"
	b := "198.51.100.0/24"
	p := CapturePlan{Routes: []netip.Prefix{netip.MustParsePrefix(a), netip.MustParsePrefix(b)},
		Bypass: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("203.0.113.5/32")}}
	assert := func(t *testing.T, s *simulatedPolicy, want ...string) {
		t.Helper()
		if !reflect.DeepEqual(s.calls, want) {
			t.Fatalf("calls=%v want=%v", s.calls, want)
		}
	}
	t.Run("foreign row survives rollback", func(t *testing.T) {
		s := &simulatedPolicy{failAdd: b}
		active, err := Activate(s, p)
		if active != nil || err == nil {
			t.Fatal("expected rollback")
		}
		assert(t, s, "install guard", "install "+a, "install "+b, "remove "+a, "remove guard")
	})
	t.Run("failed rollback retains guard and receipts", func(t *testing.T) {
		s := &simulatedPolicy{failAdd: b, failRemove: a}
		active, err := Activate(s, p)
		if active == nil || err == nil {
			t.Fatal("expected retained ownership")
		}
		assert(t, s, "install guard", "install "+a, "install "+b, "remove "+a)
		s.failRemove = ""
		if err = active.Stop(); err != nil {
			t.Fatal(err)
		}
		assert(t, s, "install guard", "install "+a, "install "+b, "remove "+a, "remove "+a, "remove guard")
	})
	for _, worker := range []string{"core", "helper"} {
		t.Run(worker+" failure then explicit stop", func(t *testing.T) {
			s := new(simulatedPolicy)
			active, err := Activate(s, p)
			if err != nil {
				t.Fatal(err)
			}
			if active.WorkerFailed() == nil {
				t.Fatal("worker loss must be reported")
			}
			assert(t, s, "install guard", "install "+a, "install "+b)
			if err = active.Stop(); err != nil {
				t.Fatal(err)
			}
			if err = active.Stop(); err != nil {
				t.Fatal(err)
			}
			assert(t, s, "install guard", "install "+a, "install "+b, "remove "+b, "remove "+a, "remove guard")
		})
	}
	t.Run("WG and outer endpoints never overlap", func(t *testing.T) {
		for _, b := range p.Bypass {
			s := new(simulatedPolicy)
			if _, err := Activate(s, CapturePlan{Routes: []netip.Prefix{b}, Bypass: p.Bypass}); err == nil {
				t.Fatal("bypass overlap accepted")
			}
			assert(t, s)
		}
	})
}
