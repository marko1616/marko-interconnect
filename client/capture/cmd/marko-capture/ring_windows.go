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
	exe, err := os.Executable()
	if err != nil {
		return nil, "", err
	}
	r := &ring{dll: windows.NewLazyDLL(filepath.Join(filepath.Dir(exe), "wintun.dll"))}
	if err = r.dll.Load(); err != nil {
		return nil, "", err
	}
	procCreate, err := resolveProc(r.dll, "WintunCreateAdapter")
	if err != nil {
		return nil, "", err
	}
	procStartSession, err := resolveProc(r.dll, "WintunStartSession")
	if err != nil {
		return nil, "", err
	}
	procGetEvent, err := resolveProc(r.dll, "WintunGetReadWaitEvent")
	if err != nil {
		return nil, "", err
	}
	procGetLUID, err := resolveProc(r.dll, "WintunGetAdapterLUID")
	if err != nil {
		return nil, "", err
	}
	if r.procReceive, err = resolveProc(r.dll, "WintunReceivePacket"); err != nil {
		return nil, "", err
	}
	if r.procRelease, err = resolveProc(r.dll, "WintunReleaseReceivePacket"); err != nil {
		return nil, "", err
	}
	if r.procAllocSend, err = resolveProc(r.dll, "WintunAllocateSendPacket"); err != nil {
		return nil, "", err
	}
	if r.procSend, err = resolveProc(r.dll, "WintunSendPacket"); err != nil {
		return nil, "", err
	}
	if r.procEndSession, err = resolveProc(r.dll, "WintunEndSession"); err != nil {
		return nil, "", err
	}
	if r.procCloseAdapter, err = resolveProc(r.dll, "WintunCloseAdapter"); err != nil {
		return nil, "", err
	}

	nonce := make([]byte, 16)
	if _, err = rand.Read(nonce); err != nil {
		return nil, "", err
	}
	name := "Interconn-" + hex.EncodeToString(nonce)
	n, _ := windows.UTF16PtrFromString(name)
	kind, _ := windows.UTF16PtrFromString("InterconnForward")
	adapter, _, callErr := syscall.SyscallN(procCreate, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(kind)), 0)
	runtime.KeepAlive(n)
	runtime.KeepAlive(kind)
	if adapter == 0 {
		return nil, "", callErr
	}
	r.adapter = adapter
	fail := func(e error) (io.ReadWriteCloser, string, error) { r.Close(); return nil, "", e }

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

	if egress != "" {
		if _, err = capture.CompleteOwned(r, func() error {
			var luid uint64
			_, _, _ = syscall.SyscallN(procGetLUID, r.adapter, uintptr(unsafe.Pointer(&luid)))
			runtime.KeepAlive(&luid)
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

var guidDevClassNet = windows.GUID{
	Data1: 0x4d36e972,
	Data2: 0xe325,
	Data3: 0x11ce,
	Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18},
}

// uninstallWintunDeviceByGUID removes an orphaned Wintun PnP adapter using SetupAPI DIF_REMOVE.
// In Wintun 0.14+, WintunOpenAdapter + WintunCloseAdapter only closes the handle without deleting
// the device node; DIF_REMOVE matches Wintun's internal AdapterRemoveInstance behavior.
func uninstallWintunDeviceByGUID(targetGUID string) error {
	devInfo, err := windows.SetupDiGetClassDevsEx(&guidDevClassNet, "", 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return fmt.Errorf("SetupDiGetClassDevsEx: %w", err)
	}
	defer windows.SetupDiDestroyDeviceInfoList(devInfo)

	for i := 0; ; i++ {
		devData, err := windows.SetupDiEnumDeviceInfo(devInfo, i)
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				return nil
			}
			return fmt.Errorf("SetupDiEnumDeviceInfo: %w", err)
		}
		hKey, err := windows.SetupDiOpenDevRegKey(devInfo, devData, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_READ)
		if err != nil {
			continue
		}
		k := registry.Key(hKey)
		netCfgID, _, errID := k.GetStringValue("NetCfgInstanceId")
		compID, _, _ := k.GetStringValue("ComponentId")
		matchingID, _, _ := k.GetStringValue("MatchingDeviceId")
		_ = k.Close()
		if errID != nil || !strings.EqualFold(strings.TrimSpace(netCfgID), strings.TrimSpace(targetGUID)) {
			continue
		}
		if !strings.Contains(strings.ToLower(compID), "wintun") && !strings.Contains(strings.ToLower(matchingID), "wintun") {
			return fmt.Errorf("refusing to remove non-Wintun adapter %s (component=%q)", targetGUID, compID)
		}
		params := windows.RemoveDeviceParams{
			ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_REMOVE),
			Scope:              windows.DI_REMOVEDEVICE_GLOBAL,
		}
		if err := windows.SetupDiSetClassInstallParams(devInfo, devData, &params.ClassInstallHeader, uint32(unsafe.Sizeof(params))); err != nil {
			return fmt.Errorf("SetupDiSetClassInstallParams(DIF_REMOVE): %w", err)
		}
		if err := windows.SetupDiCallClassInstaller(windows.DIF_REMOVE, devInfo, devData); err != nil {
			return fmt.Errorf("SetupDiCallClassInstaller(DIF_REMOVE): %w", err)
		}
		return nil
	}
}

func removeOwnedAdapter(name string) error {
	if isOwnedAdapterName(name) {
		rep := removeOrphanCapture(name, "", "")
		if !rep.OK {
			return fmt.Errorf("[%s] %s", rep.Stage, rep.Error)
		}
		return nil
	}
	if !isWireGuardAdapterName(name) {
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
	procOpen, err := resolveProc(dll, "WintunOpenAdapter")
	if err != nil {
		return err
	}
	procGetLUID, err := resolveProc(dll, "WintunGetAdapterLUID")
	if err != nil {
		return err
	}
	procClose, err := resolveProc(dll, "WintunCloseAdapter")
	if err != nil {
		return err
	}

	n, _ := windows.UTF16PtrFromString(name)
	adapter, _, callErr := syscall.SyscallN(procOpen, uintptr(unsafe.Pointer(n)))
	runtime.KeepAlive(n)
	if adapter != 0 {
		var luid uint64
		_, _, _ = syscall.SyscallN(procGetLUID, adapter, uintptr(unsafe.Pointer(&luid)))
		runtime.KeepAlive(&luid)
		_, _, _ = syscall.SyscallN(procClose, adapter)
		if luid != 0 {
			guid, err := luidToGUID(luid)
			if err != nil {
				return err
			}
			return uninstallWintunDeviceByGUID(guid.String())
		}
	} else if callErr != windows.ERROR_FILE_NOT_FOUND && callErr != windows.ERROR_NOT_FOUND {
		return fmt.Errorf("WintunOpenAdapter(%s): %w", name, callErr)
	}

	// Fallback: check native inventory for an orphaned present Wintun adapter matching name.
	inv, err := collectNativeInventory()
	if err != nil {
		return nil
	}
	for _, a := range inv.Adapters {
		if strings.EqualFold(a.Name, name) && a.Guid != "" {
			return uninstallWintunDeviceByGUID(a.Guid)
		}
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
