//go:build with_gvisor

package shared

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
)

// Simulate the IP stacks on each side, not the tunnel. The two actual
// wireguard-go devices exchange datagrams via in-memory UDP binds. No
// external route, elevated privilege, or provisioned key is required.
type hostRing struct{ link *channel.Endpoint }

func (r hostRing) Write(packet []byte) (int, error) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(slices.Clone(packet))})
	r.link.InjectInbound(header.IPv4ProtocolNumber, pkt)
	pkt.DecRef()
	return len(packet), nil
}

type peer struct {
	stack  *stack.Stack
	fabric *Fabric
	dev    *device.Device
	key    *ecdh.PrivateKey
	ip     netip.Addr
}

func (p peer) addr(port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(p.ip.As4()), Port: port}
}

func peers(t *testing.T) (peer, peer) {
	t.Helper()
	binds := bindtest.NewChannelBinds()
	var ps [2]peer
	for i, bind := range binds {
		link := channel.New(256, 1420, "")
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		})
		if err := s.CreateNIC(1, link); err != nil {
			t.Fatal(err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
		ip := netip.AddrFrom4([4]byte{10, 77, 0, byte(i + 1)})
		addr := tcpip.AddrFrom4(ip.As4())
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
		f := New(hostRing{link}, card())
		p, err := f.Open("wg0", 1420)
		must(t, err)
		must(t, p.Configure(Overlay{Addresses: []netip.Prefix{netip.PrefixFrom(ip, 24)}, Routes: prefixes("10.77.0.0/24"), MTU: 1420}))
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		must(t, err)
		dev := device.NewDevice(p, bind, device.NewLogger(device.LogLevelSilent, ""))
		ps[i] = peer{s, f, dev, key, ip}
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			for {
				pkt := link.ReadContext(ctx)
				if pkt == nil {
					return
				}
				view := pkt.ToView()
				f.Inject(view.AsSlice())
				view.Release()
				pkt.DecRef()
			}
		}()
		t.Cleanup(func() {
			cancel()
			<-stopped
			dev.Close()
			must(t, f.Detach())
			s.Close()
			s.Wait()
			link.Close()
		})
	}
	for i, p := range ps {
		other := ps[1-i]
		settings := fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\n", p.key.Bytes(), other.key.PublicKey().Bytes(), i+1, other.ip)
		must(t, p.dev.Up())
		must(t, p.dev.IpcSet(settings))
	}
	return ps[0], ps[1]
}

func TestHTTPAndInboundSurviveForwardToggle(t *testing.T) {
	const family = header.IPv4ProtocolNumber
	server, client := peers(t)
	l, err := gonet.ListenTCP(server.stack, server.addr(8123), family)
	must(t, err)
	payload := bytes.Repeat([]byte("map-data"), 16384)
	web := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/map/0" || r.Host != "10.77.0.1:8123" {
			http.Error(w, "wrong target", 400)
			return
		}
		w.Write(payload)
	})}
	defer web.Close()
	go web.Serve(l)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	conn, err := gonet.DialContextTCP(ctx, client.stack, server.addr(8123), family)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(deadline))
	reader := bufio.NewReader(conn)
	get := func() {
		t.Helper()
		req, err := http.NewRequest("GET", "http://10.77.0.1:8123/map/0", nil)
		must(t, err)
		must(t, req.Write(conn))
		res, err := http.ReadResponse(reader, req)
		must(t, err)
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		must(t, err)
		if res.StatusCode != 200 || !bytes.Equal(data, payload) {
			t.Fatalf("status %d, bytes %d", res.StatusCode, len(data))
		}
	}
	get()
	proxy := new(proxyStack)
	must(t, client.fabric.Attach(ctx, Capture{Private: prefixes("10.77.0.0/24"), IPv4: true}, proxy))
	get()
	// A new, unsolicited inbound UDP flow must reach a host listener.
	dst := client.addr(9000)
	rx, err := gonet.DialUDP(client.stack, &dst, nil, family)
	must(t, err)
	defer rx.Close()
	tx, err := gonet.DialUDP(server.stack, nil, &dst, family)
	must(t, err)
	defer tx.Close()
	must(t, rx.SetReadDeadline(deadline))
	_, err = tx.Write([]byte("inbound"))
	must(t, err)
	var packet [64]byte
	n, err := rx.Read(packet[:])
	must(t, err)
	if string(packet[:n]) != "inbound" {
		t.Fatal("inbound UDP")
	}
	must(t, client.fabric.Detach())
	get()
	if proxy.injected.Load() != 0 {
		t.Fatal("WG passed through capture stack")
	}
}
