//go:build with_gvisor && windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"marko.local/capture/shared"
	"marko.local/capture/topology"
	"marko.local/capture/wgengine"
)

// wgPlatform creates wireguard-go devices on Wintun (wintun.dll next to this
// executable) and DoH resolvers whose sockets are pinned to the uplink.
type wgPlatform struct {
	logf    func(string, ...any)
	network *sharedSession
}

type wgDevice struct {
	tun   tun.Device
	dev   *device.Device
	bind  conn.Bind
	luid  winipcfg.LUID
	idx   uint32
	lease windows.Handle
}

func (p wgPlatform) Open(name string, mtu int) (wgengine.Device, error) {
	lease, err := reserveWG(name)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			windows.CloseHandle(lease)
		}
	}()
	var t tun.Device
	var luid winipcfg.LUID
	if p.network != nil {
		t, err = p.network.Open(name, mtu)
		if err != nil {
			return nil, err
		}
		luid = p.network.luid
	} else {
		tun.WintunTunnelType = "InterconnWG"
		t, err = tun.CreateTUN(name, mtu)
		if err != nil {
			return nil, err
		}
		native, ok := t.(*tun.NativeTun)
		if !ok {
			t.Close()
			return nil, errors.New("unexpected TUN implementation")
		}
		luid = winipcfg.LUID(native.LUID())
	}
	row, err := luid.Interface()
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("adapter identity: %w", err)
	}
	logger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(f string, a ...any) { p.logf("wg: "+f, a...) },
	}
	bind := conn.NewDefaultBind()
	transferred = true
	return &wgDevice{lease: lease, tun: t, dev: device.NewDevice(t, bind, logger), bind: bind, luid: luid, idx: row.InterfaceIndex}, nil
}

func (d *wgDevice) IpcSet(uapi string) error {
	return d.dev.IpcSet(uapi)
}

func (d *wgDevice) IpcGet() (string, error) { return d.dev.IpcGet() }

func (d *wgDevice) BindUplink(up wgengine.Uplink) error {
	// Open the sockets with no peers yet. Even an immediate keepalive
	// from the first peer must use the selected uplink, not capture.
	if err := d.dev.Up(); err != nil {
		return fmt.Errorf("open WG transport: %w", err)
	}
	b, ok := d.bind.(conn.BindSocketToInterface)
	if !ok {
		return errors.New("WireGuard bind cannot be pinned to an interface")
	}
	// A family the uplink lacks is blackholed so it can never leak via another NIC.
	if err := b.BindSocketToInterface4(up.Index, !up.IPv4); err != nil {
		return fmt.Errorf("pin IPv4 to ifIndex %d: %w", up.Index, err)
	}
	if err := b.BindSocketToInterface6(up.Index, !up.IPv6); err != nil {
		return fmt.Errorf("pin IPv6 to ifIndex %d: %w", up.Index, err)
	}
	return nil
}

func ignoreExists(err error) error {
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return nil
	}
	return err
}

func ignoreMissing(err error) error {
	if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	return err
}

func (d *wgDevice) ConfigureNetwork(before, after wgengine.Network) error {
	if port, ok := d.tun.(*shared.Port); ok {
		return port.Configure(after)
	}
	return wgengine.ConfigureIndependent(d, before, after)
}

func (d *wgDevice) AddAddress(p netip.Prefix) error {
	return ignoreExists(d.luid.AddIPAddress(p))
}
func (d *wgDevice) DeleteAddress(p netip.Prefix) error {
	return ignoreMissing(d.luid.DeleteIPAddress(p))
}

func unspecified(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func (d *wgDevice) AddRoute(p netip.Prefix) error {
	return ignoreExists(d.luid.AddRoute(p, unspecified(p), 0))
}
func (d *wgDevice) DeleteRoute(p netip.Prefix) error {
	return ignoreMissing(d.luid.DeleteRoute(p, unspecified(p)))
}

func (d *wgDevice) SetMTU(mtu int) error {
	if native, ok := d.tun.(*tun.NativeTun); ok {
		native.ForceMTU(mtu)
	}
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		row, err := d.luid.IPInterface(family)
		if err != nil {
			continue // family not bound to this adapter
		}
		row.NLMTU = uint32(mtu)
		if err := row.Set(); err != nil {
			return fmt.Errorf("set MTU: %w", err)
		}
	}
	return nil
}

func (d *wgDevice) Identity() (uint64, uint32) { return uint64(d.luid), d.idx }

func (d *wgDevice) Close() error {
	d.dev.Close() // in portable mode this closes only the WireGuard port
	return windows.CloseHandle(d.lease)
}

// boundDialer pins DoH TCP sockets to the uplink, matching the outer WG UDP.
func boundDialer(index uint32) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, _ string, c syscall.RawConn) error {
			family := topology.WinAFInet
			if network == "tcp6" {
				family = topology.WinAFInet6
			}
			spec, err := topology.SocketBindPlan(family, index)
			if err != nil {
				return err
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = windows.Setsockopt(windows.Handle(fd), int32(spec.Level), int32(spec.Option), &spec.Value[0], int32(len(spec.Value)))
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return d.DialContext
}

func (p wgPlatform) Resolver(r wgengine.Resolver, up wgengine.Uplink) wgengine.Lookup {
	return wgengine.NewDoH(r, boundDialer(up.Index)).Lookup(r.Strategy, up)
}

// runWG serves the JSONL control protocol on stdin/stdout until close or EOF.
// The adapter is torn down on every exit path, including a killed parent pipe.
func runWG() error {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
	engine := wgengine.NewEngine(wgPlatform{logf: logf}, logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchSessionEnd(func() {
		cancel() // interrupt endpoint lookup before waiting on the engine lock
		if err := engine.Close(); err != nil {
			logf("shutdown: %v", err)
		}
	})
	return wgengine.Serve(ctx, engine, bufio.NewReaderSize(os.Stdin, 65536), os.Stdout)
}
