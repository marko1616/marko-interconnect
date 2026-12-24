//go:build with_gvisor

package capture

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestBridgeOneWayAndControlLifetime(t *testing.T) {
	for _, upload := range []bool{true, false} {
		t.Run(map[bool]string{true: "upload", false: "download"}[upload], func(t *testing.T) {
			t.Parallel()
			idle, run, period := 300*time.Millisecond, 750*time.Millisecond, 15*time.Millisecond
			if os.Getenv("INTERCONN_UDP_SOAK") == "1" {
				idle, run, period = 60*time.Second, 66*time.Second, 20*time.Millisecond
			}
			ctrl, server := net.Pipe()
			local, app := net.Pipe()
			relay, peer := net.Pipe()
			defer server.Close()
			defer app.Close()
			defer peer.Close()
			u := udpBridge{ctrl, relay, netip.MustParseAddrPort("192.0.2.1:443")}
			done := make(chan struct{})
			go func() { defer close(done); u.run(context.Background(), local, idle) }()
			head := []byte{0, 0, 0, 1, 192, 0, 2, 1, 1, 187}
			b := make([]byte, 80)
			deadline := time.Now().Add(run)
			app.SetDeadline(deadline.Add(2 * time.Second))
			peer.SetDeadline(deadline.Add(2 * time.Second))
			if !upload {
				for _, idx := range []int{0, 1, 2, 6, 8} {
					bad := bytes.Clone(head)
					bad[idx]++
					if _, err := peer.Write(append(bad, 99)); err != nil {
						t.Fatal(err)
					}
				}
			}
			count := 0
			for time.Now().Before(deadline) {
				data := []byte{byte(count), 42}
				from, to, wire, want := peer, app, append(head, data...), data
				if upload {
					from, to, wire, want = app, peer, data, append(head, data...)
				}
				if _, err := from.Write(wire); err != nil {
					t.Fatal(err)
				}
				n, err := to.Read(b)
				if err != nil || !bytes.Equal(want, b[:n]) {
					t.Fatalf("got %x err=%v", b[:n], err)
				}
				count++
				time.Sleep(period)
			}
			t.Logf("%d transfers, no reverse traffic", count)
			server.Close()
			select {
			case <-done:
			case <-time.After(200 * time.Millisecond):
				t.Fatal("association outlived TCP control")
			}
		})
	}
}

func TestBridgeIdleAndIPv6(t *testing.T) {
	ctrl, server := net.Pipe()
	defer server.Close()
	local, app := net.Pipe()
	defer app.Close()
	relay, peer := net.Pipe()
	defer peer.Close()
	u := udpBridge{ctrl, relay, netip.MustParseAddrPort("[::1]:443")}
	header := make([]byte, 22)
	header[3] = 4
	header[19] = 1
	header[20] = 1
	header[21] = 187
	if data, ok := u.payload(header); !ok || len(data) != 0 {
		t.Fatal("empty IPv6 datagram")
	}
	for i := range header {
		if _, ok := u.payload(header[:i]); ok {
			t.Fatal("truncation accepted")
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); u.run(context.Background(), local, 50*time.Millisecond) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle bridge still running")
	}
}
