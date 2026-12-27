//go:build with_gvisor

// Package capture connects raw IP packets to the forward service's loopback
// SOCKS ingress. It does not install a TUN adapter, routes, or WFP policy.
package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/net/proxy"
)

// PacketPort is an in-memory endpoint for raw IP packets, also suitable as
// the seam for an adapter that owns a Wintun ring.
type PacketPort struct {
	link  *channel.Endpoint
	stack *stack.Stack
}

func New(ctx context.Context, ingress netip.AddrPort, auth *proxy.Auth, private []netip.Prefix) (*PacketPort, error) {
	if !ingress.Addr().IsLoopback() || ingress.Port() == 0 {
		return nil, fmt.Errorf("non-loopback forward ingress")
	}
	return newWithStack(ctx, ingress, auth, private, tun.NewGVisorStack)
}

func newWithStack(ctx context.Context, ingress netip.AddrPort, auth *proxy.Auth, private []netip.Prefix, newStack func(stack.LinkEndpoint) (*stack.Stack, error)) (*PacketPort, error) {
	excluded := append([]netip.Prefix(nil), private...)
	for _, p := range excluded {
		if !p.IsValid() {
			return nil, fmt.Errorf("invalid private prefix")
		}
	}
	d, err := proxy.SOCKS5("tcp", ingress.String(), auth, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("forward ingress has no context dialer")
	}
	link := channel.New(128, 1500, "")
	st, err := newStack(link)
	if err != nil {
		link.Close()
		return nil, err
	}
	f := tcp.NewForwarder(st, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dest, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			r.Complete(true)
			return
		}
		dest = dest.Unmap()
		target := netip.AddrPortFrom(dest, id.LocalPort)
		var source netip.AddrPort
		if srcAddr, srcOK := netip.AddrFromSlice(id.RemoteAddress.AsSlice()); srcOK {
			source = netip.AddrPortFrom(srcAddr.Unmap(), id.RemotePort)
		}
		flow := nextFlow.Add(1)
		started := time.Now()
		note(flow, "tcp_intercept", target, started, "", 0)
		for _, prefix := range excluded {
			if prefix.Contains(dest) {
				note(flow, "excluded_prefix", target, started, "", 0)
				r.Complete(true)
				return
			}
		}
		var wait waiter.Queue
		endpoint, e := r.CreateEndpoint(&wait)
		if e != nil {
			note(flow, "local_endpoint_failed", target, started, "", 0)
			r.Complete(true)
			return
		}
		r.Complete(false)
		client := gonet.NewTCPConn(&wait, endpoint)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					note(flow, "tcp_flow_panic", target, started, fmt.Sprint(r), 0)
				}
			}()
			defer client.Close()
			flowDialer := cd
			if auth != nil && source.IsValid() {
				if proc := lookupProcessInfo("tcp", source); proc.Name != "" {
					if pd, err := proxy.SOCKS5("tcp", ingress.String(), authForProcess(auth, proc), &net.Dialer{Timeout: 3 * time.Second}); err == nil {
						if pcd, ok := pd.(proxy.ContextDialer); ok {
							flowDialer = pcd
						}
					}
				}
			}
			dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			uplink, err := flowDialer.DialContext(dialCtx, "tcp", netip.AddrPortFrom(dest, id.LocalPort).String())
			cancel()
			if err != nil {
				outcome := "socks_dial_failed"
				var ne net.Error
				switch {
				case errors.As(err, &ne) && ne.Timeout():
					outcome = "socks_timeout"
				case errors.Is(err, syscall.ECONNREFUSED):
					outcome = "socks_listener_refused"
				case errors.Is(err, syscall.ECONNRESET):
					outcome = "socks_peer_reset"
				case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
					outcome = "socks_peer_closed"
				case strings.Contains(err.Error(), "authentication"):
					outcome = "socks_auth_error"
				case strings.Contains(err.Error(), "unknown error "):
					outcome = "socks_connect_reply_failure"
				}
				note(flow, outcome, target, started, "", 0)
				return
			}
			note(flow, "socks_connected", target, started, "", 0)
			defer uplink.Close()
			stop := context.AfterFunc(ctx, func() { client.Close(); uplink.Close() })
			defer stop()
			done := make(chan struct{})
			go func() {
				defer close(done)
				n, _ := io.Copy(uplink, client)
				note(flow, "copy_finished", target, started, "upload", n)
				if u, ok := uplink.(*net.TCPConn); ok {
					u.CloseWrite()
				}
			}()
			n, _ := io.Copy(client, uplink)
			note(flow, "copy_finished", target, started, "download", n)
			client.Close()
			uplink.Close()
			<-done
		}()
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, f.HandlePacket)
	installUDP(ctx, st, ingress, auth, excluded)
	return &PacketPort{link, st}, nil
}
func (p *PacketPort) Inject(packet []byte) {
	if len(packet) == 0 || len(packet) > 1500 {
		return
	}
	var protocol tcpip.NetworkProtocolNumber
	switch packet[0] >> 4 {
	case 4:
		protocol = header.IPv4ProtocolNumber
	case 6:
		protocol = header.IPv6ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
	defer pkt.DecRef()
	p.link.InjectInbound(protocol, pkt)
}
func (p *PacketPort) Receive(ctx context.Context) []byte {
	pkt := p.link.ReadContext(ctx)
	if pkt == nil {
		return nil
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	return append([]byte(nil), view.AsSlice()...)
}

// WriteNext delivers one packet synchronously. io.Writer must not retain
// the slice: it belongs to the view only until Write returns. Receive remains
// available to callers that need to own the returned bytes.
func (p *PacketPort) WriteNext(ctx context.Context, dst io.Writer) (bool, error) {
	pkt := p.link.ReadContext(ctx)
	if pkt == nil {
		return false, nil
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	b := view.AsSlice()
	n, err := dst.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return true, err
}

func (p *PacketPort) Close() { p.stack.Close(); p.stack.Wait(); p.link.Close() }
