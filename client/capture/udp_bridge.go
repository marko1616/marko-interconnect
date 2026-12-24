//go:build with_gvisor

package capture

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"
)

// One gVisor endpoint has one fixed IP target. Only this owner closes
// the TCP lifetime, UDP relay and client; neither pump owns the other.
type udpBridge struct {
	control, relay net.Conn
	target         netip.AddrPort
}

// A deadline notification can race a successful transfer in either direction.
type activity struct {
	sync.Mutex
	last   time.Time
	closed bool
}

func (a *activity) touch() {
	a.Lock()
	defer a.Unlock()
	if !a.closed {
		a.last = time.Now()
	}
}

func (a *activity) remaining(idle time.Duration) time.Duration {
	a.Lock()
	defer a.Unlock()
	left := idle - time.Since(a.last)
	if left <= 0 {
		a.closed = true
	}
	return left
}

func (u *udpBridge) run(ctx context.Context, client net.Conn, idle time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	var pumps sync.WaitGroup
	timer := time.NewTimer(idle)
	defer func() {
		timer.Stop()
		cancel()
		u.control.Close()
		u.relay.Close()
		client.Close()
		pumps.Wait()
	}()
	a := activity{last: time.Now()}
	start := func(f func()) {
		pumps.Add(1)
		go func() {
			defer pumps.Done()
			defer cancel()
			f()
		}()
	}
	// A control EOF, transport failure or unexpected control data revokes
	// this association even if the data sockets are continuously readable.
	start(func() { var b [1]byte; _, _ = u.control.Read(b[:]) })
	start(func() { u.upload(ctx, client, &a) })
	start(func() { u.download(ctx, client, &a) })
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if left := a.remaining(idle); left > 0 {
				timer.Reset(left)
			} else {
				return
			}
		}
	}
}

func (u *udpBridge) upload(ctx context.Context, client net.Conn, a *activity) {
	b := make([]byte, 65535+22)
	ip := u.target.Addr().Unmap()
	b[3] = 1
	if ip.Is6() {
		b[3] = 4
	}
	h := 4 + copy(b[4:], ip.AsSlice())
	binary.BigEndian.PutUint16(b[h:], u.target.Port())
	h += 2
	for ctx.Err() == nil {
		n, err := client.Read(b[h:])
		if err != nil {
			return
		}
		if n+h > 65507 {
			continue
		}
		if !transfer(ctx, u.relay, b[:h+n], a) {
			return
		}
	}
}

// RFC 1928 §7: no fragment reassembly. Discard bad frames, not the
// association. Only a verified reply for this endpoint reaches gVisor.
func (u *udpBridge) payload(b []byte) ([]byte, bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return nil, false
	}
	var end int
	switch b[3] {
	case 1:
		end = 8
	case 4:
		end = 20
	default:
		return nil, false
	}
	if len(b) < end+2 {
		return nil, false
	}
	ip, ok := netip.AddrFromSlice(b[4:end])
	if !ok || ip.Unmap() != u.target.Addr().Unmap() || binary.BigEndian.Uint16(b[end:]) != u.target.Port() {
		return nil, false
	}
	return b[end+2:], true
}

func (u *udpBridge) download(ctx context.Context, client net.Conn, a *activity) {
	b := make([]byte, 65535)
	for ctx.Err() == nil {
		n, err := u.relay.Read(b)
		if err != nil {
			return
		}
		if data, ok := u.payload(b[:n]); ok && !transfer(ctx, client, data, a) {
			return
		}
	}
}

func transfer(ctx context.Context, dst net.Conn, data []byte, a *activity) bool {
	if ctx.Err() != nil || dst.SetWriteDeadline(time.Now().Add(3*time.Second)) != nil {
		return false
	}
	n, err := dst.Write(data)
	if e, ok := err.(net.Error); ok && e.Timeout() {
		return true
	} // Never retry a datagram.
	if err != nil || n != len(data) {
		return false
	}
	a.touch()
	return true
}
