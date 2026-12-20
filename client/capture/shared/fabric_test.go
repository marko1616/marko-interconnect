//go:build with_gvisor

package shared

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the real layout transaction without depending on IP Helper.
type fakeCard struct {
	addresses, routes map[netip.Prefix]bool
	skip              map[netip.Addr]bool
	dns               [2]netip.Addr
	mtu               int
	before            func(string) error
}

func card() *fakeCard {
	return &fakeCard{addresses: make(map[netip.Prefix]bool), routes: make(map[netip.Prefix]bool), skip: make(map[netip.Addr]bool), mtu: 1500}
}
func (c *fakeCard) step(op string) error {
	if c.before != nil {
		return c.before(op)
	}
	return nil
}
func toggle[K comparable](set map[K]bool, key K, on bool) error {
	if set[key] == on {
		return errors.New("duplicate add/delete")
	}
	if on {
		set[key] = true
	} else {
		delete(set, key)
	}
	return nil
}
func (c *fakeCard) Address(p netip.Prefix, on bool) error {
	if err := c.step("address"); err != nil {
		return err
	}
	return toggle(c.addresses, p, on)
}
func (c *fakeCard) Route(p netip.Prefix, on bool) error {
	if err := c.step("route"); err != nil {
		return err
	}
	return toggle(c.routes, p, on)
}
func (c *fakeCard) SkipSource(a netip.Addr, on bool) error {
	if err := c.step("skip"); err != nil {
		return err
	}
	if !c.addresses[netip.PrefixFrom(a, 30)] && !c.addresses[netip.PrefixFrom(a, 126)] {
		return errors.New("missing source address")
	}
	return toggle(c.skip, a, on)
}
func (c *fakeCard) DNS(v6 bool, a netip.Addr) error {
	if err := c.step("dns"); err != nil {
		return err
	}
	if v6 {
		c.dns[1] = a
	} else {
		c.dns[0] = a
	}
	return nil
}
func (c *fakeCard) MTU(mtu int) error {
	if err := c.step("mtu"); err != nil {
		return err
	}
	c.mtu = mtu
	return nil
}

type proxyStack struct {
	injected atomic.Int32
	packets  chan []byte
	closed   bool
}

func (p *proxyStack) Inject([]byte) { p.injected.Add(1) }
func (p *proxyStack) Receive(ctx context.Context) []byte {
	select {
	case <-ctx.Done():
		return nil
	case packet := <-p.packets:
		return packet
	}
}
func (p *proxyStack) Close() { p.closed = true }
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func prefixes(ps ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}
func dual() (Capture, Overlay) {
	routes := prefixes("10.77.0.0/24", "fd77::/64")
	return Capture{Private: routes, IPv4: true, IPv6: true}, Overlay{Addresses: prefixes("10.77.0.2/24", "fd77::2/64"), Routes: routes, MTU: 1420}
}
func frame(name string) []byte {
	a := netip.MustParseAddr(name)
	b := make([]byte, 40)
	if a.Is4() {
		b[0] = 0x45
		copy(b[16:], a.AsSlice())
	} else {
		b[0] = 0x60
		copy(b[24:], a.AsSlice())
	}
	return b
}

func TestBothOrdersAndRoleIsolation(t *testing.T) {
	for _, wgFirst := range []bool{true, false} {
		c := card()
		var host bytes.Buffer
		f := New(&host, c)
		cap, w := dual()
		proxy := new(proxyStack)
		var port *Port
		attachWG := func() {
			var err error
			port, err = f.Open("wg0", w.MTU)
			must(t, err)
			must(t, port.Configure(w))
			if _, err = f.Open("wg0", w.MTU); err == nil {
				t.Fatal("double WG open")
			}
			if !c.addresses[netip.MustParsePrefix("10.77.0.2/32")] || !c.routes[w.Routes[0]] || c.mtu != 1420 {
				t.Fatal("missing private layout")
			}
		}
		attachCapture := func() {
			must(t, f.Attach(t.Context(), cap, proxy))
			if err := f.Attach(t.Context(), cap, proxy); err == nil {
				t.Fatal("double capture")
			}
			if c.dns[0] != local4.Addr().Next() || c.dns[1] != local6.Addr().Next() {
				t.Fatal("DNS not installed")
			}
		}
		if wgFirst {
			attachWG()
			attachCapture()
		} else {
			attachCapture()
			attachWG()
		}
		if len(c.skip) != 2 || len(c.routes) <= 2 {
			t.Fatal("missing combined layout")
		}
		for _, dest := range []string{"10.77.0.1", "fd77::1"} {
			packet := frame(dest)
			f.Inject(packet)
			clear(packet) // ring memory is borrowed
			if len(port.rx) != 1 {
				t.Fatal("private packet missed port")
			}
			buf, sizes := make([]byte, 64), make([]int, 1)
			n, err := port.Read([][]byte{buf}, sizes, 16)
			must(t, err)
			if n != 1 || !slices.Equal(buf[16:16+sizes[0]], frame(dest)) {
				t.Fatal("packet changed")
			}
		}
		f.Inject([]byte{0x45})
		f.Inject(frame("198.51.100.2"))
		f.Inject(frame("2001:db8::1"))
		if proxy.injected.Load() != 2 || len(port.rx) != 0 {
			t.Fatal("split leaked private or general traffic")
		}
		n, err := port.Write([][]byte{frame("10.77.0.2"), frame("fd77::2"), frame("172.31.255.2"), frame("10.77.0.99")}, 0)
		must(t, err)
		if n != 4 || !bytes.Equal(host.Bytes(), append(frame("10.77.0.2"), frame("fd77::2")...)) {
			t.Fatal("unexpected peer injection")
		}
		if wgFirst {
			must(t, f.Detach())
			if !proxy.closed || len(c.routes) != 2 || len(c.skip) != 0 || c.dns != [2]netip.Addr{} || len(c.addresses) != 2 {
				t.Fatal("lost WG on capture stop")
			}
			f.Inject(frame("10.77.0.1"))
			f.Inject(frame("198.51.100.2"))
			if len(port.rx) != 1 || proxy.injected.Load() != 2 {
				t.Fatal("WG alone")
			}
			must(t, port.Close())
		} else {
			must(t, port.Close())
			if c.mtu != 1500 || len(c.skip) != 0 || !c.routes[w.Routes[0]] || len(c.addresses) != 2 {
				t.Fatal("lost capture on WG stop")
			}
			f.Inject(frame("10.77.0.1"))
			f.Inject(frame("fd77::1"))
			f.Inject(frame("198.51.100.2"))
			if proxy.injected.Load() != 3 {
				t.Fatal("private packet fell through to proxy")
			}
			old := port
			attachWG()
			must(t, old.Close())
			if !errors.Is(old.Configure(w), os.ErrClosed) {
				t.Fatal("stale WG port")
			}
			must(t, port.Close())
			must(t, f.Detach())
		}
		if !reflect.DeepEqual(c, card()) {
			t.Fatal("residual routes, DNS or addresses")
		}
	}
}

func TestRollbackKeepsExistingRole(t *testing.T) {
	cap, w := dual()
	for _, op := range []string{"address", "route", "skip", "dns"} {
		c := card()
		f := New(io.Discard, c)
		port, err := f.Open("wg0", w.MTU)
		must(t, err)
		must(t, port.Configure(w))
		c.before = func(name string) error {
			if name == op {
				c.before = nil
				return errors.New("injected")
			}
			return nil
		}
		proxy := new(proxyStack)
		if err = f.Attach(t.Context(), cap, proxy); err == nil || proxy.closed {
			t.Fatal(op)
		}
		if len(c.addresses) != 2 || len(c.routes) != 2 || len(c.skip) != 0 || c.dns != [2]netip.Addr{} || c.mtu != 1420 {
			t.Fatal("rollback", op)
		}
		must(t, f.Attach(t.Context(), cap, proxy))
		bad := w
		bad.Routes = prefixes("10.78.0.0/24")
		if f.CheckOverlay(bad) == nil || port.Configure(bad) == nil {
			t.Fatal("accepted drift")
		}
		bad.Routes = prefixes("172.31.255.0/30")
		if f.CheckOverlay(bad) == nil {
			t.Fatal("collision")
		}
		w.MTU = 1380
		must(t, port.Configure(w))
		if mtu, _ := port.MTU(); mtu != 1380 || c.mtu != 1380 {
			t.Fatal("MTU change")
		}
		must(t, f.Detach())
		must(t, port.Close())
		if !reflect.DeepEqual(c, card()) {
			t.Fatal("failed rollback")
		}
		w.MTU = 1420
	}
}

func TestCloseUnblocksReadAndRingFailureIsFatal(t *testing.T) {
	f := New(brokenRing{}, card())
	cap, w := dual()
	p, err := f.Open("wg0", w.MTU)
	must(t, err)
	must(t, p.Configure(w))
	done := make(chan error, 1)
	go func() { _, err := p.Read([][]byte{make([]byte, 60)}, []int{0}, 0); done <- err }()
	must(t, p.Close())
	select {
	case e := <-done:
		if !errors.Is(e, os.ErrClosed) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("reader stuck")
	}
	proxy := &proxyStack{packets: make(chan []byte, 1)}
	must(t, f.Attach(t.Context(), cap, proxy))
	proxy.packets <- frame("198.51.100.2")
	select {
	case err := <-f.Failure():
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("failure hidden")
	}
	must(t, f.Detach())
}

type brokenRing struct{}

func (brokenRing) Write([]byte) (int, error) { return 0, nil }

func TestWGAttachFailureKeepsCaptureAndPrivateDrop(t *testing.T) {
	c := card()
	f := New(io.Discard, c)
	cap, w := dual()
	proxy := new(proxyStack)
	must(t, f.Attach(t.Context(), cap, proxy))
	p, err := f.Open("wg0", w.MTU)
	must(t, err)
	c.before = func(op string) error {
		if op == "skip" {
			c.before = nil
			return errors.New("source update failed")
		}
		return nil
	}
	if p.Configure(w) == nil {
		t.Fatal("partial WG attach")
	}
	must(t, p.Close())
	if len(c.addresses) != 2 || !c.routes[w.Routes[0]] || c.mtu != 1500 || c.dns[0] != local4.Addr().Next() {
		t.Fatal("capture layout was not restored")
	}
	f.Inject(frame("10.77.0.1"))
	f.Inject(frame("192.0.2.1"))
	if proxy.injected.Load() != 1 {
		t.Fatal("private drop or ordinary capture changed")
	}
	must(t, f.Detach())
	if !reflect.DeepEqual(c, card()) {
		t.Fatal("residual state")
	}
}

func TestRollbackFailureRequiresReplacingTheHelper(t *testing.T) {
	c := card()
	f := New(io.Discard, c)
	cap, w := dual()
	p, err := f.Open("wg0", w.MTU)
	must(t, err)
	must(t, p.Configure(w))
	c.before = func(op string) error {
		if op == "skip" {
			c.before = func(string) error { return errors.New("rollback failed") }
			return errors.New("source update failed")
		}
		return nil
	}
	if f.Attach(t.Context(), cap, new(proxyStack)) == nil {
		t.Fatal("unconfirmed attach")
	}
	select {
	case <-f.Failure():
	case <-time.After(time.Second):
		t.Fatal("unknown adapter state was not retired")
	}
}
