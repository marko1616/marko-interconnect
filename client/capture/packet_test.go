//go:build with_gvisor

package capture

import (
	"context"
	"fmt"
	"github.com/sagernet/gvisor/pkg/buffer"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	tun "github.com/sagernet/sing-tun"
)

// Test-only path lets a synthetic destination also name a real loopback trap.
func loopbackTestStack(link stack.LinkEndpoint) (*stack.Stack, error) {
	st := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{
		ipv4.NewProtocolWithOptions(ipv4.Options{AllowExternalLoopbackTraffic: true}),
	}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	if e := st.CreateNIC(tun.DefaultNIC, link); e != nil {
		return nil, gonet.TranslateNetstackError(e)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: tun.DefaultNIC}})
	if e := st.SetSpoofing(tun.DefaultNIC, true); e != nil {
		return nil, gonet.TranslateNetstackError(e)
	}
	if e := st.SetPromiscuousMode(tun.DefaultNIC, true); e != nil {
		return nil, gonet.TranslateNetstackError(e)
	}
	return st, nil
}

func session(t *testing.T, ingress netip.AddrPort, dest netip.AddrPort) (*gonet.TCPConn, error) {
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
	return gonet.DialContextTCP(ctx, s, tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tcpip.AddrFrom4(dest.Addr().As4()), Port: dest.Port()}, header.IPv4ProtocolNumber)
}

func TestPacketTCPRelay(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	result := make(chan error, 1)
	go func() {
		c, e := l.Accept()
		if e != nil {
			result <- e
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var b [10]byte
		if _, e = io.ReadFull(c, b[:3]); e != nil {
			result <- e
			return
		}
		if _, e = c.Write([]byte{5, 0}); e != nil {
			result <- e
			return
		}
		if _, e = io.ReadFull(c, b[:]); e != nil {
			result <- e
			return
		}
		if b != [10]byte{5, 1, 0, 1, 192, 0, 2, 10, 0, 80} {
			result <- fmt.Errorf("wrong SOCKS request: %v", b)
			return
		}
		if _, e = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
			result <- e
			return
		}
		if _, e = io.ReadFull(c, b[:4]); e != nil {
			result <- e
			return
		}
		if string(b[:4]) != "ping" {
			result <- fmt.Errorf("wrong payload")
			return
		}
		_, e = c.Write([]byte("pong"))
		result <- e
	}()
	c, err := session(t, l.Addr().(*net.TCPAddr).AddrPort(), netip.MustParseAddrPort("192.0.2.10:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(c, b); err != nil || string(b) != "pong" {
		t.Fatalf("reply %q, %v", b, err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
}

func TestPrivateIsNotDialedAndUnavailableCoreDoesNotDialDirect(t *testing.T) {
	t.Run("private", func(t *testing.T) {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		c, err := session(t, l.Addr().(*net.TCPAddr).AddrPort(), netip.MustParseAddrPort("10.77.0.8:22"))
		if c != nil {
			c.Close()
			t.Fatal("private TCP accepted")
		}
		if err == nil {
			t.Fatal("private did not reject")
		}
		l.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if inbound, e := l.Accept(); e == nil {
			inbound.Close()
			t.Fatal("private connection reached SOCKS")
		}
	})
	t.Run("no-direct", func(t *testing.T) {
		direct, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer direct.Close()
		reserved, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		absent := reserved.Addr().(*net.TCPAddr).AddrPort()
		reserved.Close()
		c, err := session(t, absent, direct.Addr().(*net.TCPAddr).AddrPort())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e := c.Read(make([]byte, 1)); e == nil {
			t.Fatal("expected failure after SOCKS dial failure")
		} else if n, ok := e.(net.Error); ok && n.Timeout() {
			t.Fatal("failure only observed as read timeout")
		}
		direct.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if inbound, e := direct.Accept(); e == nil {
			inbound.Close()
			t.Fatal("direct fallback occurred")
		}
	})
}

type packetWriter func([]byte) (int, error)

func (w packetWriter) Write(b []byte) (int, error) { return w(b) }

func TestWriteNextOwnsViewUntilSynchronousWriteReturns(t *testing.T) {
	port := &PacketPort{link: channel.New(1, 1500, "")}
	defer port.link.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, want := range []error{nil, io.ErrShortWrite, io.ErrClosedPipe} {
		var list stack.PacketBufferList
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("packet"))})
		list.PushBack(p)
		n, err := port.link.WritePackets(list)
		p.DecRef()
		if n != 1 || err != nil {
			t.Fatalf("enqueue: %d, %v", n, err)
		}
		ok, got := port.WriteNext(ctx, packetWriter(func(b []byte) (int, error) {
			if string(b) != "packet" {
				t.Fatalf("corrupt payload %q", b)
			}
			if want == io.ErrShortWrite {
				return 1, nil
			}
			if want != nil {
				return 0, want
			}
			return len(b), nil
		}))
		if !ok || got != want {
			t.Fatalf("write: %v, %v; want %v", ok, got, want)
		}
	}
	cancel()
	if ok, err := port.WriteNext(ctx, io.Discard); ok || err != nil {
		t.Fatalf("cancel: %v, %v", ok, err)
	}
}
