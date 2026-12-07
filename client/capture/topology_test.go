//go:build with_gvisor

package capture

import (
	"errors"
	"net/netip"
	"testing"
)

func TestProductionRoutePlanAndOwnedRollback(t *testing.T) {
	private := []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}
	r, e := RoutePrefixes(private, true, true)
	if e != nil {
		t.Fatal(e)
	}
	count := func(ip string) int {
		n := 0
		for _, p := range r {
			if p.Contains(netip.MustParseAddr(ip)) {
				n++
			}
		}
		return n
	}
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888", "172.31.255.2", "fd7a:6d61:726b:ffff::2"} {
		if count(ip) != 1 {
			t.Fatal("managed destination must enter once", ip)
		}
	}
	for _, ip := range []string{"10.77.0.2", "127.0.0.1", "::1", "fe80::1", "ff02::1"} {
		if count(ip) != 0 {
			t.Fatal("excluded destination captured", ip)
		}
	}
	only4, _ := RoutePrefixes(private, true, false)
	for _, p := range only4 {
		if p.Addr().Is6() {
			t.Fatal("unconfirmed IPv6 captured")
		}
	}
	if _, e = RoutePrefixes(private, false, false); e == nil {
		t.Fatal("no egress accepted")
	}
	if _, e = RoutePrefixes([]netip.Prefix{netip.MustParsePrefix("172.31.255.0/24")}, true, true); e == nil {
		t.Fatal("address conflict accepted")
	}
	for _, fail := range []bool{false, true} {
		o := &fakeAdapter{}
		_, e := CompleteOwned(o, func() error {
			if fail {
				return errors.New("mid-install conflict")
			}
			return nil
		})
		if fail {
			if e == nil || o.closes != 1 {
				t.Fatal("failed install not unwound")
			}
		} else {
			if e != nil || o.closes != 0 {
				t.Fatal("normal install closed early")
			}
			o.Close()
		}
		if o.closes != 1 {
			t.Fatal("wrong adapter ownership")
		}
	}
}

type fakeAdapter struct{ closes int }

func (f *fakeAdapter) Close() error { f.closes++; return nil }
