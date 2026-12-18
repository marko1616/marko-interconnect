package wgengine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"
)

// Device is the OS-facing half: one live Wintun adapter driven by wireguard-go.
// The adapter (and its LUID, addresses and local listeners) lives exactly as
// long as the Device; Reconfigure never recreates it.
type Device interface {
	IpcSet(uapi string) error
	IpcGet() (string, error)
	// BindUplink pins outer UDP to the physical interface (IP_UNICAST_IF).
	BindUplink(up Uplink) error
	AddAddress(netip.Prefix) error
	DeleteAddress(netip.Prefix) error
	AddRoute(netip.Prefix) error
	DeleteRoute(netip.Prefix) error
	SetMTU(int) error
	Identity() (luid uint64, ifIndex uint32)
	Close() error
}

// Platform creates devices and resolvers bound to an uplink.
type Platform interface {
	Open(name string, mtu int) (Device, error)
	Resolver(r Resolver, up Uplink) Lookup
}

// Engine serialises every operation on one device.
type Engine struct {
	mu       sync.Mutex
	platform Platform
	dev      Device
	spec     Spec
	uplink   Uplink
	eps      Endpoints
	lookup   Lookup
	logf     func(format string, args ...any)
}

func NewEngine(p Platform, logf func(string, ...any)) *Engine {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Engine{platform: p, logf: logf}
}

// resolve fills endpoints for every peer; failures leave a peer pending, never abort.
func (e *Engine) resolve(ctx context.Context, s Spec, lookup Lookup) (Endpoints, []string) {
	eps := Endpoints{}
	var pending []string
	for _, p := range s.Peers {
		addrs, err := lookup(ctx, p.Host)
		if err != nil || len(addrs) == 0 {
			pending = append(pending, p.PublicKey.Short())
			e.logf("wg: endpoint for peer %s (%s) unresolved: %v", p.PublicKey.Short(), p.Host, err)
			continue
		}
		eps[p.PublicKey] = netip.AddrPortFrom(addrs[0], p.Port)
	}
	return eps, pending
}

type Result struct {
	LUID    uint64   `json:"luid"`
	IfIndex uint32   `json:"if_index"`
	Changed bool     `json:"changed"`
	Pending []string `json:"pending_peers,omitempty"`
}

func (e *Engine) Init(ctx context.Context, s Spec, up Uplink) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dev != nil {
		return Result{}, errors.New("device already initialised")
	}
	if err := s.Validate(); err != nil {
		return Result{}, err
	}
	if err := up.Validate(); err != nil {
		return Result{}, err
	}
	lookup := e.platform.Resolver(s.Resolver, up)
	eps, pending := e.resolve(ctx, s, lookup)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	dev, err := e.platform.Open(s.Interface.Name, s.Interface.MTU)
	if err != nil {
		return Result{}, fmt.Errorf("create %s: %w", s.Interface.Name, err)
	}
	steps := []func() error{
		func() error { return dev.IpcSet(FullConfig(s, eps)) },
		func() error { return dev.BindUplink(up) },
		func() error { return dev.SetMTU(s.Interface.MTU) },
		func() error { return eachPrefix(s.Interface.Addresses, dev.AddAddress) },
		func() error { return eachPrefix(s.Routes(), dev.AddRoute) },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			_ = dev.Close()
			return Result{}, err
		}
	}
	e.dev, e.spec, e.uplink, e.eps, e.lookup = dev, s, up, eps, lookup
	luid, idx := dev.Identity()
	return Result{LUID: luid, IfIndex: idx, Changed: true, Pending: pending}, nil
}

func eachPrefix(ps []netip.Prefix, f func(netip.Prefix) error) error {
	for _, p := range ps {
		if err := f(p); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// Reconfigure applies a new spec/uplink to the live device in place.
func (e *Engine) Reconfigure(ctx context.Context, s Spec, up Uplink) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dev == nil {
		return Result{}, errors.New("device not initialised")
	}
	if err := s.Validate(); err != nil {
		return Result{}, err
	}
	if err := up.Validate(); err != nil {
		return Result{}, err
	}
	if s.Interface.Name != e.spec.Interface.Name {
		return Result{}, errors.New("interface name changed; a restart is required")
	}
	changed := false
	if up != e.uplink {
		if err := e.dev.BindUplink(up); err != nil {
			return Result{}, fmt.Errorf("rebind uplink: %w", err)
		}
		changed = true
	}
	lookup := e.lookup
	if up != e.uplink || s.Resolver != e.spec.Resolver {
		lookup = e.platform.Resolver(s.Resolver, up)
	}
	eps, pending := e.resolve(ctx, s, lookup)
	// Keep a previous endpoint when a re-resolution failed transiently.
	for _, p := range s.Peers {
		if _, ok := eps[p.PublicKey]; !ok {
			if old, ok := e.eps[p.PublicKey]; ok && e.samePeerHost(p) {
				eps[p.PublicKey] = old
			}
		}
	}
	if delta := Delta(e.spec, s, e.eps, eps); delta != "" {
		if err := e.dev.IpcSet(delta); err != nil {
			return Result{}, fmt.Errorf("apply peers: %w", err)
		}
		changed = true
	}
	if s.Interface.MTU != e.spec.Interface.MTU {
		if err := e.dev.SetMTU(s.Interface.MTU); err != nil {
			return Result{}, err
		}
		changed = true
	}
	removedAddr, addedAddr := Diff(e.spec.Interface.Addresses, s.Interface.Addresses)
	removedRoute, addedRoute := Diff(e.spec.Routes(), s.Routes())
	for _, step := range []func() error{
		func() error { return eachPrefix(addedAddr, e.dev.AddAddress) },
		func() error { return eachPrefix(addedRoute, e.dev.AddRoute) },
		func() error { return eachPrefix(removedRoute, e.dev.DeleteRoute) },
		func() error { return eachPrefix(removedAddr, e.dev.DeleteAddress) },
	} {
		if err := step(); err != nil {
			return Result{}, err
		}
	}
	changed = changed || len(addedAddr)+len(removedAddr)+len(addedRoute)+len(removedRoute) > 0
	e.spec, e.uplink, e.eps, e.lookup = s, up, eps, lookup
	luid, idx := e.dev.Identity()
	return Result{LUID: luid, IfIndex: idx, Changed: changed, Pending: pending}, nil
}

func (e *Engine) samePeerHost(p Peer) bool {
	for _, q := range e.spec.Peers {
		if q.PublicKey == p.PublicKey {
			return q.Host == p.Host && q.Port == p.Port
		}
	}
	return false
}

// Reresolve re-queries host-named peers and rewrites only endpoints whose DNS
// answer moved. A peer that roamed on its own keeps its roamed endpoint until
// DNS actually changes.
func (e *Engine) Reresolve(ctx context.Context) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dev == nil {
		return 0, nil
	}
	next := Endpoints{}
	for k, v := range e.eps {
		next[k] = v
	}
	for _, p := range e.spec.Peers {
		if isIP(p.Host) {
			continue
		}
		addrs, err := e.lookup(ctx, p.Host)
		if err != nil || len(addrs) == 0 {
			continue
		}
		cur, ok := e.eps[p.PublicKey]
		if ok && containsAddr(addrs, cur.Addr()) {
			continue
		}
		next[p.PublicKey] = netip.AddrPortFrom(addrs[0], p.Port)
	}
	delta := Delta(e.spec, e.spec, e.eps, next)
	if delta == "" {
		return 0, nil
	}
	if err := e.dev.IpcSet(delta); err != nil {
		return 0, err
	}
	moved := 0
	for k, v := range next {
		if e.eps[k] != v {
			moved++
			e.logf("wg: peer %s endpoint now %s", k.Short(), v)
		}
	}
	e.eps = next
	return moved, nil
}

func containsAddr(addrs []netip.Addr, a netip.Addr) bool {
	for _, x := range addrs {
		if x == a {
			return true
		}
	}
	return false
}

type Status struct {
	LUID    uint64       `json:"luid"`
	IfIndex uint32       `json:"if_index"`
	Uplink  uint32       `json:"uplink_index"`
	Peers   []PeerStatus `json:"peers"`
}

func (e *Engine) Status() (Status, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dev == nil {
		return Status{}, errors.New("device not initialised")
	}
	dump, err := e.dev.IpcGet()
	if err != nil {
		return Status{}, err
	}
	luid, idx := e.dev.Identity()
	return Status{LUID: luid, IfIndex: idx, Uplink: e.uplink.Index, Peers: ParseStatus(dump, e.spec.Peers)}, nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dev == nil {
		return nil
	}
	err := e.dev.Close()
	e.dev = nil
	return err
}

// Request is one JSONL control line from the broker.
type Request struct {
	Op     string `json:"op"`
	Spec   *Spec  `json:"spec,omitempty"`
	Uplink Uplink `json:"uplink"`
}

type Reply struct {
	OK     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Result *Result `json:"result,omitempty"`
	Status *Status `json:"status,omitempty"`
}

// ReresolveEvery is how often host-named peers are re-resolved.
var ReresolveEvery = 60 * time.Second

// Serve runs the control protocol until "close" or EOF on in. Replies are one
// JSON object per line on out; nothing secret is ever written to out.
func Serve(ctx context.Context, e *Engine, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer e.Close()
	go func() {
		t := time.NewTicker(ReresolveEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := e.Reresolve(ctx); err != nil {
					e.logf("wg: re-resolve failed: %v", err)
				}
			}
		}
	}()
	enc := json.NewEncoder(out)
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		var req Request
		reply := Reply{OK: true}
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			reply = Reply{Error: "invalid request: " + err.Error()}
		} else {
			reply = handle(ctx, e, req)
		}
		if err := enc.Encode(reply); err != nil {
			return err
		}
		if req.Op == "close" {
			return nil
		}
	}
	return scanner.Err()
}

func handle(ctx context.Context, e *Engine, req Request) Reply {
	fail := func(err error) Reply { return Reply{Error: err.Error()} }
	opCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	switch req.Op {
	case "init", "reconfigure":
		if req.Spec == nil {
			return fail(errors.New("missing spec"))
		}
		op := e.Init
		if req.Op == "reconfigure" {
			op = e.Reconfigure
		}
		r, err := op(opCtx, *req.Spec, req.Uplink)
		if err != nil {
			return fail(err)
		}
		return Reply{OK: true, Result: &r}
	case "status":
		s, err := e.Status()
		if err != nil {
			return fail(err)
		}
		return Reply{OK: true, Status: &s}
	case "close":
		if err := e.Close(); err != nil {
			return fail(err)
		}
		return Reply{OK: true}
	default:
		return fail(fmt.Errorf("unknown op %q", req.Op))
	}
}
