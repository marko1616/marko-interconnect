//go:build with_gvisor && windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"

	"golang.org/x/net/proxy"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"marko.local/capture"
	"marko.local/capture/shared"
	"marko.local/capture/topology"
	"marko.local/capture/wgengine"
)

type windowsCard struct{ luid winipcfg.LUID }

func (c windowsCard) Address(p netip.Prefix, add bool) error {
	if add {
		return c.luid.AddIPAddress(p)
	}
	return ignoreMissing(c.luid.DeleteIPAddress(p))
}
func (c windowsCard) Route(p netip.Prefix, add bool) error {
	if add {
		return ignoreExists(c.luid.AddRoute(p, unspecified(p), 0))
	}
	return ignoreMissing(c.luid.DeleteRoute(p, unspecified(p)))
}
func (c windowsCard) SkipSource(ip netip.Addr, skip bool) error {
	row, err := c.luid.IPAddress(ip)
	if err != nil {
		return err
	}
	row.SkipAsSource = skip
	return row.Set()
}
func (c windowsCard) DNS(v6 bool, server netip.Addr) error {
	if !server.IsValid() {
		return setAdapterDNS(uint64(c.luid), v6, "")
	}
	return setAdapterDNS(uint64(c.luid), v6, server.String())
}
func (c windowsCard) MTU(mtu int) error {
	var rows []winipcfg.MibIPInterfaceRow
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		row, err := c.luid.IPInterface(family)
		if err != nil {
			if ignoreMissing(err) == nil {
				continue
			}
			return err
		}
		rows = append(rows, *row)
	}
	for i, row := range rows {
		row.NLMTU = uint32(mtu)
		if row.Family == windows.AF_INET6 {
			row.NLMTU = max(1280, row.NLMTU)
		}
		if err := row.Set(); err != nil {
			for j := range rows[:i] {
				err = errors.Join(err, rows[j].Set())
			}
			return err
		}
	}
	if len(rows) == 0 {
		return errors.New("no IP family on the shared adapter")
	}
	return nil
}

type sharedSession struct {
	*shared.Fabric
	luid winipcfg.LUID
	name string
}

func (s *sharedSession) Start(ctx context.Context, raw json.RawMessage) error {
	var cfg struct {
		Ingress                    netip.AddrPort
		Username, Password, Egress string
		Private                    []netip.Prefix
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return errors.New("invalid capture configuration")
	}
	if !cfg.Ingress.Addr().IsLoopback() || cfg.Username == "" || len(cfg.Password) != 48 {
		return errors.New("missing authenticated capture bridge")
	}
	inv, err := collectNativeInventory()
	if err != nil {
		return fmt.Errorf("inspect capture addresses: %w", err)
	}
	inv.classifyShadows(s.name)
	for _, n := range inv.Stale {
		if !strings.EqualFold(n, s.name) {
			return fmt.Errorf("another capture adapter %s exists; run Recover before starting", n)
		}
	}
	if len(inv.Collision) != 0 {
		return fmt.Errorf("capture address collision on %v", inv.Collision)
	}
	data, err := probe(cfg.Egress)
	if err != nil {
		return err
	}
	var up uplink
	if err := json.Unmarshal(data, &up); err != nil {
		return err
	}
	portCtx, cancel := context.WithCancel(ctx)
	port, err := capture.New(portCtx, cfg.Ingress, &proxy.Auth{User: cfg.Username, Password: cfg.Password}, cfg.Private)
	if err != nil {
		cancel()
		return err
	}
	managed := &capturePort{port, cancel}
	if err = s.Attach(ctx, shared.Capture{Private: cfg.Private, IPv4: up.IPv4, IPv6: up.IPv6}, managed); err != nil {
		managed.Close()
		return err
	}
	return nil
}

type capturePort struct {
	*capture.PacketPort
	cancel context.CancelFunc
}

func (p *capturePort) Close()        { p.cancel(); p.PacketPort.Close() }
func (s *sharedSession) Stop() error { return s.Detach() }

func openShared(name string) (*ring, error) {
	inv, err := collectNativeInventory()
	if err != nil {
		return nil, err
	}
	inv.classifyShadows(name)
	if len(inv.Detached) >= shadowLimit {
		return nil, fmt.Errorf("Windows still lists %d detached interfaces; restart Windows before creating more", len(inv.Detached))
	}
	if len(inv.Collision) > 0 {
		return nil, errors.New("capture address collision; verify uplink and existing tunnels")
	}
	guid, err := topology.SharedGUID(name)
	if err != nil {
		return nil, err
	}
	for _, a := range inv.Adapters {
		if strings.EqualFold(a.Name, name) || strings.EqualFold(a.Guid, guid) {
			return nil, errors.New("shared adapter name is in use; recover the previous session first")
		}
	}
	if len(inv.Stale) > 0 {
		return nil, fmt.Errorf("unresolved capture adapter %s; stop both roles and run Recover", inv.Stale[0])
	}
	ring, err := createRing(name)
	if err != nil {
		return nil, err
	}
	luid := winipcfg.LUID(ring.luid)
	identity, err := luid.Interface()
	if err != nil || identity.Alias() != name {
		ring.Close()
		if err != nil {
			return nil, fmt.Errorf("read shared adapter identity: %w", err)
		}
		return nil, errors.New("Windows assigned a different adapter name; run Recover and restart")
	}
	return ring, nil
}

// The broker sends role-specific commands over its two inherited pipes. The
// helper is also the sole Wintun owner through every attach and detach.
func runShared(name string) error {
	lease, err := reserveWG(name)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(lease)
	ring, err := openShared(name)
	if err != nil {
		// This is the only reply and precedes the command loop. The UI
		// must show the native startup reason, not just a closed pipe.
		detail := fmt.Errorf("create shared adapter %s: %w", name, err)
		writeErr := json.NewEncoder(os.Stdout).Encode(wgengine.Reply{Fatal: true, Error: detail.Error()})
		return errors.Join(detail, writeErr)
	}
	luid := winipcfg.LUID(ring.luid)
	network := &sharedSession{shared.New(ring, windowsCard{luid}), luid, name}
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
	engine := wgengine.NewEngine(wgPlatform{logf: logf, network: network}, logf)
	ctx, cancel := context.WithCancel(context.Background())
	capture.EnableFlowEvents()
	release := sync.OnceFunc(func() {
		cancel()
		// Releasing the native adapter first also removes all of its routes
		// if Windows interrupts the remainder of shutdown.
		if err := ring.Close(); err != nil {
			logf("adapter shutdown: %v", err)
		}
	})
	defer release()
	watchSessionEnd(release)
	finished := make(chan error, 2)
	go func() { finished <- network.Run(ring) }()
	go func() { finished <- wgengine.ServeWithCapture(ctx, engine, os.Stdin, os.Stdout, network) }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-network.Failure():
		return err
	case err := <-finished:
		return err
	}
}
