//go:build with_gvisor

// Package shared splits a single owned IP ring before any TCP/UDP processing.
// Only the parent owns the kernel ring. A WireGuard Device owns a detachable
// virtual port; closing it cannot close the ring or a Forward session.
package shared

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

type Forward interface {
	Inject([]byte)
	Receive(context.Context) []byte
	Close()
}

type Fabric struct {
	mu      sync.RWMutex
	out     io.Writer
	card    Card
	capture *captureSide
	wire    *Port
	overlay Overlay
	failure chan error
}
type captureSide struct {
	Forward
	plan   Capture
	cancel context.CancelFunc
	done   chan struct{}
}

func New(out io.Writer, card Card) *Fabric {
	return &Fabric{out: out, card: card, failure: make(chan error, 1)}
}

func (f *Fabric) Failure() <-chan error { return f.failure }
func (f *Fabric) fail(err error) {
	select {
	case f.failure <- err:
	default:
	}
}

func (f *Fabric) write(packet []byte) error {
	n, err := f.out.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	if err != nil {
		f.fail(err)
	}
	return err
}

// Run is the only reader. No gVisor flow, ICMP handler or application
// sniffer can consume a WG packet, even while the peer is being restarted.
func (f *Fabric) Run(r io.Reader) error {
	packet := make([]byte, 65536)
	for {
		n, err := r.Read(packet)
		if err != nil {
			return err
		}
		f.Inject(packet[:n])
	}
}

func destination(packet []byte) netip.Addr {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(packet[16:20]))
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(packet[24:40]))
	}
	return netip.Addr{}
}

func contains(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (f *Fabric) Inject(packet []byte) {
	dst := destination(packet)
	if !dst.IsValid() {
		return
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.wire != nil && contains(f.overlay.Routes, dst) {
		// Do not let a stalled peer block the only ring reader. The input
		// buffer is immediately reused by Wintun, so enqueue our own bytes.
		select {
		case f.wire.rx <- slices.Clone(packet):
		default:
		}
		return
	}
	if c := f.capture; c != nil && !contains(c.plan.Private, dst) {
		c.Inject(packet)
	}
}

func (f *Fabric) capturePlan() Capture {
	if f.capture == nil {
		return Capture{}
	}
	return f.capture.plan
}

// Attach consumes the stack on success only.
func (f *Fabric) Attach(ctx context.Context, plan Capture, port Forward) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !plan.IPv4 && !plan.IPv6 {
		return errors.New("no confirmed capture family")
	}
	if f.capture != nil {
		return errors.New("capture already active")
	}
	if err := f.change(plan, f.overlay); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	c := &captureSide{port, plan, cancel, make(chan struct{})}
	f.capture = c
	go func() {
		defer close(c.done)
		for {
			data := port.Receive(ctx)
			if ctx.Err() != nil {
				return
			}
			if data == nil {
				f.fail(errors.New("capture stack stopped"))
				return
			}
			if f.write(data) != nil {
				return
			}
		}
	}()
	return nil
}

func (f *Fabric) Detach() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.capture
	if c == nil {
		return nil
	}
	err := f.change(Capture{}, f.overlay)
	f.capture = nil
	c.cancel()
	<-c.done
	c.Close()
	if err != nil {
		f.fail(err)
	}
	return err
}

// Port is the packet interface of wireguard-go, never a Windows adapter.
// The channel is bounded, and Close interrupts a blocked Read without
// closing a queue a concurrent ring reader may be writing.
type Port struct {
	parent    *Fabric
	name      string
	mtu       atomic.Int32
	rx        chan []byte
	events    chan tun.Event
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
}

var _ tun.Device = (*Port)(nil)

func (f *Fabric) Open(name string, mtu int) (*Port, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.wire != nil {
		return nil, errors.New("WireGuard already active")
	}
	p := &Port{parent: f, name: name, rx: make(chan []byte, 256), events: make(chan tun.Event, 1), done: make(chan struct{})}
	p.mtu.Store(int32(mtu))
	f.wire = p
	return p, nil
}

func (p *Port) Configure(next Overlay) error {
	f := p.parent
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.wire != p {
		return os.ErrClosed
	}
	if err := f.change(f.capturePlan(), next); err != nil {
		return err
	}
	f.overlay = next
	if p.mtu.Swap(int32(next.MTU)) != int32(next.MTU) {
		select {
		case p.events <- tun.EventMTUUpdate:
		default:
		}
	}
	return nil
}
func (p *Port) File() *os.File           { return nil }
func (p *Port) Name() (string, error)    { return p.name, nil }
func (p *Port) Events() <-chan tun.Event { return p.events }
func (p *Port) MTU() (int, error)        { return int(p.mtu.Load()), nil }
func (p *Port) BatchSize() int           { return 1 }
func (p *Port) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-p.done:
		return 0, os.ErrClosed
	case b := <-p.rx:
		select {
		case <-p.done:
			return 0, os.ErrClosed
		default:
		}
		if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || len(bufs[0])-offset < len(b) {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(bufs[0][offset:], b)
		return 1, nil
	}
}
func (p *Port) Write(bufs [][]byte, offset int) (int, error) {
	f := p.parent
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.wire != p {
		return 0, os.ErrClosed
	}
	for i, buf := range bufs {
		if offset < 0 || offset > len(buf) {
			return i, io.ErrShortBuffer
		}
		packet := buf[offset:]
		// Never let a peer inject traffic addressed to the capture-side
		// resolver or another local NIC. wireguard-go verifies peer source.
		dst := destination(packet)
		for _, a := range f.overlay.Addresses {
			if a.Addr() == dst {
				if err := f.write(packet); err != nil {
					return i, err
				}
				break
			}
		}
	}
	return len(bufs), nil
}
func (p *Port) Close() error {
	p.closeOnce.Do(func() {
		close(p.done)
		f := p.parent
		f.mu.Lock()
		defer f.mu.Unlock()
		close(p.events)
		p.closeErr = f.change(f.capturePlan(), Overlay{})
		f.overlay = Overlay{}
		f.wire = nil
		if p.closeErr != nil {
			f.fail(p.closeErr)
		}
	})
	return p.closeErr
}
