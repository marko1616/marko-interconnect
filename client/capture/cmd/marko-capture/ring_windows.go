//go:build with_gvisor && windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"marko.local/capture"
	"marko.local/capture/topology"
)

type probeEvidence struct {
	Elevated           *bool                          `json:"elevated"`
	HyperV             string                         `json:"hyperv"`
	ExternalSwitches   *int                           `json:"external_switches"`
	ManagementAdapters int                            `json:"management_adapters"`
	Associations       []topology.AssociationEvidence `json:"associations"`
}
type topologyReport struct {
	Detached   []string             `json:"detached,omitempty"`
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
	luid             uint64
	dll              *windows.LazyDLL
	adapter, session uintptr
	event            windows.Handle

	procReceive      uintptr
	procRelease      uintptr
	procAllocSend    uintptr
	procSend         uintptr
	procEndSession   uintptr
	procCloseAdapter uintptr

	closed atomic.Bool
	active sync.WaitGroup
	entry  sync.Mutex
}

func resolveProc(dll *windows.LazyDLL, name string) (uintptr, error) {
	p := dll.NewProc(name)
	if err := p.Find(); err != nil {
		return 0, fmt.Errorf("wintun %s: %w", name, err)
	}
	return p.Addr(), nil
}

// wintunBuf wraps a C-heap pointer returned by wintun.dll into a Go byte slice
// without triggering go vet unsafeptr warnings.
func wintunBuf(ptr uintptr, size int) []byte {
	// Wintun packet ring buffers live in non-Go virtual memory outside the Go GC heap.
	return unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&ptr))), size)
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
	nonce := make([]byte, 16)
	if _, err = rand.Read(nonce); err != nil {
		return nil, "", err
	}
	name := "Interconn-" + hex.EncodeToString(nonce)
	r, err := createRing(name)
	if err != nil {
		return nil, "", err
	}
	if egress != "" {
		if _, err = capture.CompleteOwned(r, func() error { return configureAdapterIPAndRoutes(r.luid, routes, u.IPv4, u.IPv6) }); err != nil {
			return nil, "", err
		}
	}
	return r, name, nil
}

// createRing never opens or adopts an existing interface.
func createRing(name string) (*ring, error) {
	if !topology.IsOwnedCaptureAdapterName(name) || !strings.HasPrefix(name, "Interconn-") {
		return nil, fmt.Errorf("invalid capture adapter name")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	r := &ring{dll: windows.NewLazyDLL(filepath.Join(filepath.Dir(exe), "wintun.dll"))}
	if err = r.dll.Load(); err != nil {
		return nil, err
	}
	procCreate, err := resolveProc(r.dll, "WintunCreateAdapter")
	if err != nil {
		return nil, err
	}
	procStartSession, err := resolveProc(r.dll, "WintunStartSession")
	if err != nil {
		return nil, err
	}
	procGetEvent, err := resolveProc(r.dll, "WintunGetReadWaitEvent")
	if err != nil {
		return nil, err
	}
	procGetLUID, err := resolveProc(r.dll, "WintunGetAdapterLUID")
	if err != nil {
		return nil, err
	}
	if r.procReceive, err = resolveProc(r.dll, "WintunReceivePacket"); err != nil {
		return nil, err
	}
	if r.procRelease, err = resolveProc(r.dll, "WintunReleaseReceivePacket"); err != nil {
		return nil, err
	}
	if r.procAllocSend, err = resolveProc(r.dll, "WintunAllocateSendPacket"); err != nil {
		return nil, err
	}
	if r.procSend, err = resolveProc(r.dll, "WintunSendPacket"); err != nil {
		return nil, err
	}
	if r.procEndSession, err = resolveProc(r.dll, "WintunEndSession"); err != nil {
		return nil, err
	}
	if r.procCloseAdapter, err = resolveProc(r.dll, "WintunCloseAdapter"); err != nil {
		return nil, err
	}

	n, _ := windows.UTF16PtrFromString(name)
	kind, _ := windows.UTF16PtrFromString("InterconnForward")
	// Pin the SWD instance to the broker's random pre-creation receipt.
	// WinTun 0.14.1 uses RequestedGUID as the software device instance ID.
	requested, err := topology.SharedGUID(name)
	if err != nil {
		return nil, err
	}
	guid, err := windows.GUIDFromString(requested)
	if err != nil {
		return nil, err
	}
	adapter, _, callErr := syscall.SyscallN(procCreate, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(kind)), uintptr(unsafe.Pointer(&guid)))
	runtime.KeepAlive(&guid)
	runtime.KeepAlive(n)
	runtime.KeepAlive(kind)
	if adapter == 0 {
		return nil, callErr
	}
	r.adapter = adapter
	fail := func(e error) (*ring, error) { r.Close(); return nil, e }

	session, _, callErr := syscall.SyscallN(procStartSession, r.adapter, 0x800000)
	if session == 0 {
		return fail(callErr)
	}
	r.session = session

	event, _, callErr := syscall.SyscallN(procGetEvent, r.session)
	if event == 0 {
		return fail(callErr)
	}
	r.event = windows.Handle(event)

	var luid uint64
	_, _, _ = syscall.SyscallN(procGetLUID, r.adapter, uintptr(unsafe.Pointer(&luid)))
	runtime.KeepAlive(&luid)
	if luid == 0 {
		return fail(fmt.Errorf("WintunGetAdapterLUID returned zero LUID"))
	}
	r.luid = luid
	return r, nil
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

var guidDevClassNet = windows.GUID{
	Data1: 0x4d36e972,
	Data2: 0xe325,
	Data3: 0x11ce,
	Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18},
}

// Include non-present nodes: a stale IP Helper row may outlive DIGCF_PRESENT.
func uninstallWG(target topology.Adapter) error {
	devInfo, err := windows.SetupDiGetClassDevsEx(&guidDevClassNet, "", 0, 0, 0, "")
	if err != nil {
		return fmt.Errorf("enumerate network devices: %w", err)
	}
	defer windows.SetupDiDestroyDeviceInfoList(devInfo)
	var match *windows.DevInfoData
	for i := 0; ; i++ {
		data, err := windows.SetupDiEnumDeviceInfo(devInfo, i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			return fmt.Errorf("enumerate device %d: %w", i, err)
		}
		h, err := windows.SetupDiOpenDevRegKey(devInfo, data, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_READ)
		if err != nil {
			continue
		}
		k := registry.Key(h)
		id, _, err := k.GetStringValue("NetCfgInstanceId")
		k.Close()
		if err != nil || !strings.EqualFold(id, target.Guid) {
			continue
		}
		if match != nil {
			return fmt.Errorf("multiple PnP devices for GUID %s; refusing cleanup", id)
		}
		match = data
	}
	if match == nil {
		return fmt.Errorf("no readable PnP device for %s GUID %s", target.Name, target.Guid)
	}
	rows, err := adapterRows()
	if err != nil {
		return err
	}
	current, err := topology.DownWG(rows, target.Name)
	if err != nil {
		return err
	}
	if current.Index != target.Index || current.Guid != target.Guid {
		return fmt.Errorf("%s identity changed before removal", target.Name)
	}
	instance, err := windows.SetupDiGetDeviceInstanceId(devInfo, match)
	if err != nil {
		return fmt.Errorf("read PnP identity: %w", err)
	}
	wName, err := readDeviceStringProp(devInfo, match, &devpkeyWintunName)
	if err != nil {
		return fmt.Errorf("read DEVPKEY_Wintun_Name: %w", err)
	}
	desc, err := readDeviceDesc(devInfo, match)
	if err != nil {
		return err
	}
	device := topology.PnPDevice{InstanceID: instance, WintunName: wName, Description: desc}
	if err := topology.CheckWGDevice(current, device, target.Guid); err != nil {
		return err
	}
	reboot, err := uninstallDevice(devInfo, match, instance)
	if err != nil {
		return err
	}
	if reboot {
		return fmt.Errorf("Windows requires a restart to finish removing %s", instance)
	}
	return nil
}

func adapterRows() ([]topology.Adapter, error) {
	inv, err := collectNativeInventory()
	if err != nil {
		return nil, fmt.Errorf("adapter inventory: %w", err)
	}
	return inv.Adapters, nil
}

// Existence, not thread-affine mutex ownership, excludes another helper
// (including another portable folder) for the whole device lifetime.
func reserveWG(name string) (windows.Handle, error) {
	key, err := windows.UTF16PtrFromString(`Global\InterconnWG-` + name)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutex(nil, false, key)
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return 0, fmt.Errorf("cannot reserve %s for exclusive use: %w", name, err)
	}
	return h, nil
}

func removeOwnedAdapter(name string) error {
	if isOwnedAdapterName(name) {
		// Shared identities encode their requested GUID. A legacy name
		// without one must continue through the legacy ownership checks.
		rep := removeOrphanCapture(name, pinnedWintunID(name), "")
		if !rep.OK {
			return fmt.Errorf("[%s] %s", rep.Stage, rep.Error)
		}
		return nil
	}
	if !isWireGuardAdapterName(name) {
		return fmt.Errorf("refusing to remove non-owned adapter name")
	}
	lease, err := reserveWG(name)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(lease)
	rows, err := adapterRows()
	if err != nil {
		return err
	}
	target, err := topology.DownWG(rows, name)
	if err != nil || target.Index == 0 {
		return err
	}
	removeErr := uninstallWG(target)
	if err := topology.AwaitWGRemoval(target, adapterRows, time.Sleep); err != nil {
		return errors.Join(removeErr, err)
	}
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
		p, _, callErr := syscall.SyscallN(r.procReceive, r.session, uintptr(unsafe.Pointer(&size)))
		runtime.KeepAlive(&size)
		if p != 0 {
			n := copy(b, wintunBuf(p, int(size)))
			_, _, _ = syscall.SyscallN(r.procRelease, r.session, p)
			return n, nil
		}
		if callErr == windows.ERROR_HANDLE_EOF {
			return 0, io.EOF
		}
		if callErr != windows.ERROR_NO_MORE_ITEMS {
			return 0, callErr
		}
		_, _ = windows.WaitForSingleObject(r.event, 100)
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
	p, _, callErr := syscall.SyscallN(r.procAllocSend, r.session, uintptr(len(b)))
	if p == 0 {
		if callErr == windows.ERROR_BUFFER_OVERFLOW {
			// Packet devices drop on congestion. A write error would stop capture.
			return len(b), nil
		}
		return 0, callErr
	}
	copy(wintunBuf(p, len(b)), b)
	_, _, _ = syscall.SyscallN(r.procSend, r.session, p)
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
		_, _, _ = syscall.SyscallN(r.procEndSession, r.session)
	}
	if r.adapter != 0 {
		_, _, _ = syscall.SyscallN(r.procCloseAdapter, r.adapter)
	}
	return nil
}
