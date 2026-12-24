//go:build with_gvisor

package capture

import (
	"context"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func udpSession(t *testing.T, ingress netip.AddrPort, dest netip.AddrPort) (*gonet.UDPConn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}
	newStack := tun.NewGVisorStack
	if dest.Addr().IsLoopback() {
		newStack = loopbackTestStack
	}
	p, err := newWithStack(ctx, ingress, nil, prefixes, newStack)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	link := channel.New(128, 1500, "")
	s, err := newStack(link)
	if err != nil {
		cancel()
		p.Close()
		t.Fatal(err)
	}
	addr := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	proto := tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}
	if e := s.AddProtocolAddress(tun.DefaultNIC, proto, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	out := make(chan struct{}, 2)
	go func() {
		defer func() { out <- struct{}{} }()
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			p.Inject(v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}()
	go func() {
		defer func() { out <- struct{}{} }()
		for {
			packet := p.Receive(ctx)
			if packet == nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
			link.InjectInbound(header.IPv4ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-out
		<-out
		p.Close()
		s.Close()
		s.Wait()
		link.Close()
	})
	return gonet.DialUDP(s, nil, &tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tcpip.AddrFrom4(dest.Addr().As4()), Port: dest.Port()}, header.IPv4ProtocolNumber)
}
func TestPacketUDPAssociationRoundTrips(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	done := make(chan error, 1)
	received := make(chan struct{})
	defer close(received)
	go func() {
		c, e := l.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 3)
		if _, e = io.ReadFull(c, b); e != nil {
			done <- e
			return
		}
		c.Write([]byte{5, 0})
		b = make([]byte, 4)
		if _, e = io.ReadFull(c, b); e != nil {
			done <- e
			return
		}
		if b[0] != 5 || b[1] != 3 || b[2] != 0 || (b[3] != 1 && b[3] != 4) {
			done <- io.ErrUnexpectedEOF
			return
		}
		size := 6
		if b[3] == 4 {
			size = 18
		}
		b = make([]byte, size)
		if _, e = io.ReadFull(c, b); e != nil {
			done <- e
			return
		}
		if string(b) != string(make([]byte, size)) {
			done <- io.ErrUnexpectedEOF
			return
		}
		port := relay.LocalAddr().(*net.UDPAddr).Port
		c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		var first string
		for i := 0; i < 2; i++ {
			relay.SetReadDeadline(time.Now().Add(3 * time.Second))
			b = make([]byte, 4096)
			n, peer, e := relay.ReadFromUDP(b)
			if e != nil {
				done <- e
				return
			}
			if n != 14 || string(b[10:n]) != "ping" {
				done <- io.ErrUnexpectedEOF
				return
			}
			if i == 0 {
				first = peer.String()
			} else if first != peer.String() {
				done <- io.ErrUnexpectedEOF
				return
			}
			copy(b[10:], []byte("pong"))
			if _, e = relay.WriteToUDP(b[:n], peer); e != nil {
				done <- e
				return
			}
		}
		done <- nil
		// EOF now revokes the relay, including a response still in flight.
		<-received
	}()
	c, err := udpSession(t, l.Addr().(*net.TCPAddr).AddrPort(), netip.MustParseAddrPort("192.0.2.10:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	for i := 0; i < 2; i++ {
		if _, err = c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4)
		n, e := c.Read(b)
		if e != nil || string(b[:n]) != "pong" {
			t.Fatalf("reply %q: %v", b[:n], e)
		}
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
func TestPacketUDPPrivateAndFailureNeverDirect(t *testing.T) {
	t.Run("private", func(t *testing.T) {
		l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		c, e := udpSession(t, l.Addr().(*net.TCPAddr).AddrPort(), netip.MustParseAddrPort("10.77.0.7:443"))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.Write([]byte("private"))
		l.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if s, e := l.Accept(); e == nil {
			s.Close()
			t.Fatal("private datagram reached proxy")
		}
	})
	t.Run("core unavailable", func(t *testing.T) {
		l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		dead := l.Addr().(*net.TCPAddr).AddrPort()
		l.Close()
		trap, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		defer trap.Close()
		c, e := udpSession(t, dead, trap.LocalAddr().(*net.UDPAddr).AddrPort())
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.Write([]byte("must-not-direct"))
		trap.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, _, e = trap.ReadFromUDP(make([]byte, 64)); e == nil {
			t.Fatal("unexpected direct datagram")
		}
	})
}

func TestManagedDNSPacketUsesLoopbackResolver(t *testing.T) {
	resolver, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer resolver.Close()
	done := make(chan error, 1)
	go func() {
		b := make([]byte, 100)
		resolver.SetDeadline(time.Now().Add(3 * time.Second))
		n, from, e := resolver.ReadFromUDP(b)
		if e == nil && string(b[:n]) != "query" {
			e = io.ErrUnexpectedEOF
		}
		if e == nil {
			_, e = resolver.WriteToUDP([]byte("answer"), from)
		}
		done <- e
	}()
	c, e := udpSession(t, resolver.LocalAddr().(*net.UDPAddr).AddrPort(), netip.MustParseAddrPort("172.31.255.2:53"))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e = c.Write([]byte("query")); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 100)
	n, e := c.Read(b)
	if e != nil || string(b[:n]) != "answer" {
		t.Fatal(n, e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

func TestManagedDNSReleasesAfterOneReply(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(2 * time.Second))
	go func() {
		var buf [64]byte
		n, peer, err := upstream.ReadFromUDP(buf[:])
		if err == nil {
			_, _ = upstream.WriteToUDP(buf[:n], peer)
		}
	}()

	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxy, client := net.Pipe()
	defer proxy.Close()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan struct{})
	go func() {
		relayManagedDNS(lifetime, proxy, upstream.LocalAddr().(*net.UDPAddr).AddrPort())
		close(done)
	}()
	if _, err := client.Write([]byte("synthetic query")); err != nil {
		t.Fatal(err)
	}
	var reply [64]byte
	n, err := client.Read(reply[:])
	if err != nil || string(reply[:n]) != "synthetic query" {
		t.Fatalf("reply = %q, err = %v", reply[:n], err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("DNS relay held its slot after sending the response")
	}
}
