//go:build with_gvisor

package capture

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"golang.org/x/net/proxy"
)

func installUDP(ctx context.Context, st *stack.Stack, ingress netip.AddrPort, auth *proxy.Auth, excluded []netip.Prefix) {
	udpSlots := make(chan struct{}, 64)
	dnsSlots := make(chan struct{}, 64)
	var udpDropped, dnsDropped atomic.Uint64
	st.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		dest, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			return true
		}
		dest = dest.Unmap()
		var source netip.AddrPort
		if srcAddr, srcOK := netip.AddrFromSlice(id.RemoteAddress.AsSlice()); srcOK {
			source = netip.AddrPortFrom(srcAddr.Unmap(), id.RemotePort)
		}
		for _, p := range excluded {
			if p.Contains(dest) {
				return true
			}
		}
		managedDNS := id.LocalPort == 53 && (dest == netip.MustParseAddr("172.31.255.2") || dest == netip.MustParseAddr("fd7a:6d61:726b:ffff::2"))
		slots, dropped, event := udpSlots, &udpDropped, "udp_slots_full"
		if managedDNS {
			slots, dropped, event = dnsSlots, &dnsDropped, "dns_slots_full"
		}
		select {
		case slots <- struct{}{}:
		default:
			// Log at powers of two to expose saturation without logging each drop.
			n := dropped.Add(1)
			if n&(n-1) == 0 {
				note(1, 0, event, netip.AddrPortFrom(dest, id.LocalPort), time.Now(), fmt.Sprintf("dropped_%d", n), 0)
			}
			return true
		}
		var wait waiter.Queue
		// Borrow the caller's packet only during CreateEndpoint. The upstream
		// Forwarder.HandlePacket clones it without exposing a release operation.
		request := udp.NewForwarderRequest(st, id, pkt)
		endpoint, err := request.CreateEndpoint(&wait)
		if err != nil {
			<-slots
			return true
		}
		client := gonet.NewUDPConn(&wait, endpoint)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					note(1, 0, "udp_flow_panic", netip.AddrPortFrom(dest, id.LocalPort), time.Now(), fmt.Sprint(r), 0)
				}
			}()
			defer func() { <-slots }()
			defer client.Close()
			if managedDNS {
				relayManagedDNS(ctx, client, ingress)
				return
			}
			flowAuth := auth
			if auth != nil && source.IsValid() {
				flowAuth = authForProcess(auth, lookupProcessName("udp", source))
			}
			dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			uplink, err := udpAssociation(dialCtx, ingress, flowAuth, netip.AddrPortFrom(dest, id.LocalPort))
			cancel()
			if err != nil {
				return
			}
			defer uplink.Close()
			stop := context.AfterFunc(ctx, func() { client.Close(); uplink.Close() })
			defer stop()
			done := make(chan struct{})
			target := M.SocksaddrFromNetIP(netip.AddrPortFrom(dest, id.LocalPort))
			go func() {
				defer close(done)
				defer client.Close()
				defer uplink.Close()
				b := make([]byte, 65535)
				for {
					client.SetReadDeadline(time.Now().Add(60 * time.Second))
					n, e := client.Read(b)
					if e != nil {
						return
					}
					uplink.SetWriteDeadline(time.Now().Add(3 * time.Second))
					if _, e = uplink.WriteTo(b[:n], target.UDPAddr()); e != nil {
						return
					}
				}
			}()
			b := make([]byte, 65535)
			for {
				uplink.SetReadDeadline(time.Now().Add(60 * time.Second))
				n, from, e := uplink.ReadFrom(b)
				if e != nil {
					break
				}
				if M.SocksaddrFromNet(from) != target {
					break
				}
				client.SetWriteDeadline(time.Now().Add(3 * time.Second))
				if _, e = client.Write(b[:n]); e != nil {
					break
				}
			}
			client.Close()
			uplink.Close()
			<-done
		}()
		return true
	})
}

func udpAssociation(ctx context.Context, ingress netip.AddrPort, auth *proxy.Auth, target netip.AddrPort) (*socks.AssociatePacketConn, error) {
	tcp, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", ingress.String())
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			tcp.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { tcp.Close() })
	defer stop()
	tcp.SetDeadline(time.Now().Add(3 * time.Second))
	user, password := "", ""
	if auth != nil {
		user, password = auth.User, auth.Password
	}
	reply, err := socks.ClientHandshake5(tcp, socks5.CommandUDPAssociate, M.SocksaddrFromNetIP(netip.MustParseAddrPort("0.0.0.0:0")), user, password)
	if err != nil {
		return nil, err
	}
	if !reply.Bind.Addr.IsLoopback() || reply.Bind.Port == 0 {
		return nil, fmt.Errorf("non-loopback UDP relay")
	}
	socket, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", reply.Bind.String())
	if err != nil {
		return nil, err
	}
	tcp.SetDeadline(time.Time{})
	success = true
	return socks.NewAssociatePacketConn(socket, M.SocksaddrFromNetIP(target), tcp), nil
}

// This DNS address belongs only to the newly created capture interface.
func relayManagedDNS(ctx context.Context, client net.Conn, ingress netip.AddrPort) {
	upstream, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(ingress))
	if err != nil {
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); upstream.Close() })
	defer stop()
	b := make([]byte, 4096)
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := client.Read(b)
	if err != nil {
		return
	}
	upstream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = upstream.Write(b[:n]); err != nil {
		return
	}
	n, err = upstream.Read(b)
	if err != nil {
		return
	}
	client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = client.Write(b[:n])
}
