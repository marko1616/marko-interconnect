//go:build with_gvisor && windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"marko.local/capture"
	"marko.local/capture/topology"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

type probeEvidence struct {
	Elevated           *bool                          `json:"elevated"`
	HyperV             string                         `json:"hyperv"`
	ExternalSwitches   *int                           `json:"external_switches"`
	ManagementAdapters int                            `json:"management_adapters"`
	Associations       []topology.AssociationEvidence `json:"associations"`
}
type topologyReport struct {
	Probe      probeEvidence        `json:"probe"`
	Rejected   []topology.Rejection `json:"rejected"`
	Adapters   []topology.Adapter   `json:"adapters"`
	Candidates []topology.Candidate `json:"candidates"`
	Stale      []string             `json:"stale"`
	Collision  []string             `json:"collision"`
	Warnings   []string             `json:"warnings"`
}

func discover() (*topologyReport, error) {
	r, err := collectNativeInventory()
	if err != nil {
		return nil, fmt.Errorf("native inventory: %w", err)
	}
	r.Candidates, r.Rejected, err = topology.Evaluate(r.Adapters)
	if err != nil {
		return nil, err
	}
	var socketWarnings []string
	r.Candidates, r.Rejected, socketWarnings = topology.ApplySocketChecks(r.Candidates, r.Rejected, confirmSocket)
	r.Warnings = append(r.Warnings, socketWarnings...)
	return r, nil
}
func probe(name string) ([]byte, error) {
	r, err := discover()
	if err != nil {
		return nil, err
	}
	for _, c := range r.Candidates {
		if c.Name == name {
			return json.Marshal(uplink{c.Name, c.Index, c.Guid, c.IPv4, c.IPv6})
		}
	}
	for _, rejected := range r.Rejected {
		if rejected.Name == name {
			return nil, fmt.Errorf("UPLINK_UNAVAILABLE: %s: %s", name, rejected.Reason)
		}
	}
	return nil, fmt.Errorf("UPLINK_NO_ROUTE: selected L3 uplink unavailable: %s", name)
}

func confirmSocket(family int, index uint32) error {
	spec, err := topology.SocketBindPlan(family, index)
	if err != nil {
		return err
	}
	// --topology can run before net.Dial ever initializes Winsock.
	var data windows.WSAData
	if err := windows.WSAStartup(0x202, &data); err != nil {
		return fmt.Errorf("WSAStartup: %w", err)
	}
	defer windows.WSACleanup()

	checks := []struct {
		name  string
		sType int
		proto int
	}{
		{"UDP", windows.SOCK_DGRAM, windows.IPPROTO_UDP},
		{"TCP", windows.SOCK_STREAM, windows.IPPROTO_TCP},
	}
	for _, ck := range checks {
		s, err := windows.Socket(spec.Family, ck.sType, ck.proto)
		if err != nil {
			return fmt.Errorf("%s socket(family=%d): %w", ck.name, spec.Family, err)
		}
		err = windows.Setsockopt(s, int32(spec.Level), int32(spec.Option), &spec.Value[0], int32(len(spec.Value)))
		_ = windows.Closesocket(s)
		if err != nil {
			return fmt.Errorf("%s %s(level=%d, opt=%d, ifIndex=%d, order=%s): %w", ck.name, spec.OptionName, spec.Level, spec.Option, index, spec.ByteOrder, err)
		}
	}
	return nil
}

type uplink struct {
	Name  string `json:"name"`
	Index uint32 `json:"index"`
	Guid  string `json:"guid"`
	IPv4  bool   `json:"ipv4"`
	IPv6  bool   `json:"ipv6"`
}

// Only this live CreateAdapter handle owns cleanup. Never open/adopt old adapters.
type ring struct {
	dll              *windows.LazyDLL
	adapter, session uintptr
	event            windows.Handle
	closed           atomic.Bool
	active           sync.WaitGroup
	entry            sync.Mutex
}

func (r *ring) call(name string, args ...uintptr) (uintptr, error) {
	v, _, e := r.dll.NewProc(name).Call(args...)
	if v == 0 {
		return 0, e
	}
	return v, nil
}
func openRing(egress string, private []netip.Prefix) (io.ReadWriteCloser, string, error) {
	var u uplink
	var routes []netip.Prefix
	var err error
	if egress != "" {
		data, e := probe(egress)
		if e != nil {
			return nil, "", e
		}
		if err = json.Unmarshal(data, &u); err != nil {
			return nil, "", err
		}
		routes, err = capture.RoutePrefixes(private, u.IPv4, u.IPv6)
		if err != nil {
			return nil, "", err
		}
	}
	if egress != "" {
		inv, e := collectNativeInventory()
		if e != nil {
			return nil, "", e
		}
		if len(inv.Stale) > 0 {
			return nil, "", fmt.Errorf("an existing interconn-client/Marko capture adapter is present; run Recover or inspect it before starting TUN capture")
		}
		if len(inv.Collision) > 0 {
			return nil, "", fmt.Errorf("capture address collision")
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, "", err
	}
	r := &ring{dll: windows.NewLazyDLL(filepath.Join(filepath.Dir(exe), "wintun.dll"))}
	if err = r.dll.Load(); err != nil {
		return nil, "", err
	}
	nonce := make([]byte, 16)
	if _, err = rand.Read(nonce); err != nil {
		return nil, "", err
	}
	name := "Interconn-" + hex.EncodeToString(nonce)
	n, _ := windows.UTF16PtrFromString(name)
	kind, _ := windows.UTF16PtrFromString("InterconnForward")
	r.adapter, err = r.call("WintunCreateAdapter", uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(kind)), 0)
	if err != nil {
		return nil, "", err
	}
	fail := func(e error) (io.ReadWriteCloser, string, error) { r.Close(); return nil, "", e }
	r.session, err = r.call("WintunStartSession", r.adapter, 0x800000)
	if err != nil {
		return fail(err)
	}
	event, err := r.call("WintunGetReadWaitEvent", r.session)
	if err != nil {
		return fail(err)
	}
	r.event = windows.Handle(event)
	if egress != "" {
		if _, err = capture.CompleteOwned(r, func() error {
			var luid uint64
			_, _, _ = r.dll.NewProc("WintunGetAdapterLUID").Call(r.adapter, uintptr(unsafe.Pointer(&luid)))
			if luid == 0 {
				return fmt.Errorf("WintunGetAdapterLUID returned zero LUID")
			}
			return configureAdapterIPAndRoutes(luid, routes, u.IPv4, u.IPv6)
		}); err != nil {
			return nil, "", err
		}
	}
	// On route failure CloseAdapter removes only this freshly created interface.
	return r, name, nil
}

func isOwnedAdapterName(name string) bool {
	var rest string
	switch {
	case strings.HasPrefix(name, "Interconn-"):
		rest = strings.TrimPrefix(name, "Interconn-")
	case strings.HasPrefix(name, "Marko-"):
		rest = strings.TrimPrefix(name, "Marko-")
	default:
		return false
	}
	if len(rest) != 32 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isWireGuardAdapterName(name string) bool {
	if len(name) < 3 || len(name) > 6 || !strings.HasPrefix(name, "wg") {
		return false
	}
	for i := 2; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

func removeOwnedAdapter(name string) error {
	if !isOwnedAdapterName(name) && !isWireGuardAdapterName(name) {
		return fmt.Errorf("refusing to remove non-owned adapter name")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dll := windows.NewLazyDLL(filepath.Join(filepath.Dir(exe), "wintun.dll"))
	if err = dll.Load(); err != nil {
		return err
	}
	n, _ := windows.UTF16PtrFromString(name)
	adapter, _, callErr := dll.NewProc("WintunOpenAdapter").Call(uintptr(unsafe.Pointer(n)))
	if adapter == 0 {
		if callErr == windows.ERROR_FILE_NOT_FOUND || callErr == windows.ERROR_NOT_FOUND {
			return nil
		}
		return fmt.Errorf("WintunOpenAdapter(%s): %w", name, callErr)
	}
	_, _, _ = dll.NewProc("WintunCloseAdapter").Call(adapter)
	return nil
}
func (r *ring) Read(b []byte) (int, error) {
	r.entry.Lock()
	if r.closed.Load() {
		r.entry.Unlock()
		return 0, io.ErrClosedPipe
	}
	r.active.Add(1)
	r.entry.Unlock()
	defer r.active.Done()
	for !r.closed.Load() {
		var size uint32
		p, err := r.call("WintunReceivePacket", r.session, uintptr(unsafe.Pointer(&size)))
		if p != 0 {
			n := copy(b, unsafe.Slice((*byte)(unsafe.Pointer(p)), size))
			r.dll.NewProc("WintunReleaseReceivePacket").Call(r.session, p)
			return n, nil
		}
		if err == windows.ERROR_HANDLE_EOF {
			return 0, io.EOF
		}
		if err != windows.ERROR_NO_MORE_ITEMS {
			return 0, err
		}
		windows.WaitForSingleObject(r.event, 100)
	}
	return 0, io.EOF
}
func (r *ring) Write(b []byte) (int, error) {
	r.entry.Lock()
	if r.closed.Load() {
		r.entry.Unlock()
		return 0, io.ErrClosedPipe
	}
	r.active.Add(1)
	r.entry.Unlock()
	defer r.active.Done()
	if r.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if len(b) == 0 {
		return 0, nil
	}
	p, err := r.call("WintunAllocateSendPacket", r.session, uintptr(len(b)))
	if err == windows.ERROR_BUFFER_OVERFLOW {
		// Packet devices drop on congestion. A write error would stop capture.
		return len(b), nil
	}
	if err != nil {
		return 0, err
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(p)), len(b)), b)
	r.dll.NewProc("WintunSendPacket").Call(r.session, p)
	return len(b), nil
}
func (r *ring) Close() error {
	r.entry.Lock()
	if r.closed.Swap(true) {
		r.entry.Unlock()
		return nil
	}
	r.entry.Unlock()
	r.active.Wait()
	if r.session != 0 {
		r.dll.NewProc("WintunEndSession").Call(r.session)
	}
	if r.adapter != 0 {
		r.dll.NewProc("WintunCloseAdapter").Call(r.adapter)
	}
	return nil
}
