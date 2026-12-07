//go:build with_gvisor && windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"marko.local/capture"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// Scripts are fixed source. Operator values travel only through JSON stdin.
func powershell(script string, input any) ([]byte, error) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	script = `[Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false); [Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false); ` + script
	c := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
	r, w := io.Pipe()
	c.Stdin = r
	go func() { defer w.Close(); json.NewEncoder(w).Encode(input) }()
	defer r.Close()
	out, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("native topology operation failed: %w", err)
	}
	return out, nil
}

const probeScript = `$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd()|ConvertFrom-Json
$a=@(Get-NetAdapter -Physical | Where-Object { $_.Name -ceq $p.Name -and $_.Status -eq 'Up' })
if($a.Count -ne 1){throw 'physical uplink not confirmed'}
$i=$a[0].ifIndex
$v4=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '169.254.*'}).Count -gt 0
$v6=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object {$_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike 'fe80:*'}).Count -gt 0
$v4=$v4 -and (@(Get-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object {$_.NextHop -ne '0.0.0.0' -and $_.State -ne 'Dead'}).Count -gt 0)
$v6=$v6 -and (@(Get-NetRoute -InterfaceIndex $i -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Where-Object {$_.NextHop -ne '::' -and $_.State -ne 'Dead'}).Count -gt 0)
if(-not ($v4 -or $v6)){throw 'no physical default route'}
@{name=$a[0].Name; index=$i; guid=$a[0].InterfaceGuid.ToString(); ipv4=$v4; ipv6=$v6}|ConvertTo-Json -Compress`

func probe(name string) ([]byte, error) {
	data, err := powershell(probeScript, map[string]string{"Name": name})
	if err != nil {
		return nil, err
	}
	var u uplink
	if err = json.Unmarshal(data, &u); err != nil {
		return nil, err
	}
	// Match the core's Windows UDP control path, but do not swallow bind6 errors.
	// No packets are sent and no routes or interface settings are changed.
	if u.IPv4 {
		u.IPv4 = confirmSocket(windows.AF_INET, u.Index) == nil
	}
	if u.IPv6 {
		u.IPv6 = confirmSocket(windows.AF_INET6, u.Index) == nil
	}
	if !u.IPv4 && !u.IPv6 {
		return nil, fmt.Errorf("physical socket binding unavailable")
	}
	return json.Marshal(u)
}

func confirmSocket(family int, index uint32) error {
	s, err := windows.Socket(family, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer windows.Closesocket(s)
	var wire [4]byte
	binary.BigEndian.PutUint32(wire[:], index)
	v4 := int(binary.LittleEndian.Uint32(wire[:]))
	if family == windows.AF_INET {
		return windows.SetsockoptInt(s, windows.IPPROTO_IP, 31, v4)
	}
	if err = windows.SetsockoptInt(s, windows.IPPROTO_IP, 31, v4); err != nil {
		return err
	}
	return windows.SetsockoptInt(s, windows.IPPROTO_IPV6, 31, int(index))
}

type uplink struct {
	Name  string `json:"name"`
	Index uint32 `json:"index"`
	Guid  string `json:"guid"`
	IPv4  bool   `json:"ipv4"`
	IPv6  bool   `json:"ipv6"`
}

const routeScript = `$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd()|ConvertFrom-Json
$a=@(Get-NetAdapter | Where-Object {$_.Name -ceq $p.Name}); if($a.Count -ne 1){throw 'adapter missing'}; $i=$a[0].ifIndex
if($p.V4){New-NetIPAddress -InterfaceIndex $i -IPAddress '172.31.255.1' -PrefixLength 30 -PolicyStore ActiveStore | Out-Null}
if($p.V6){New-NetIPAddress -InterfaceIndex $i -IPAddress 'fd7a:6d61:726b:ffff::1' -PrefixLength 126 -PolicyStore ActiveStore | Out-Null}
$dns=@();if($p.V4){$dns+='172.31.255.2'};if($p.V6){$dns+='fd7a:6d61:726b:ffff::2'};Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses $dns
foreach($r in $p.Routes){$nh=if($r.Contains(':')){'::'}else{'0.0.0.0'}; New-NetRoute -InterfaceIndex $i -DestinationPrefix $r -NextHop $nh -RouteMetric 0 -PolicyStore ActiveStore | Out-Null}
'installed'`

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
func openRing(egress string, private []netip.Prefix) (io.ReadWriteCloser, error) {
	var u uplink
	var routes []netip.Prefix
	var err error
	if egress != "" {
		data, e := probe(egress)
		if e != nil {
			return nil, e
		}
		if err = json.Unmarshal(data, &u); err != nil {
			return nil, err
		}
		routes, err = capture.RoutePrefixes(private, u.IPv4, u.IPv6)
		if err != nil {
			return nil, err
		}
	}
	if egress != "" {
		_, err = powershell(`$ErrorActionPreference='Stop'; if(@(Get-NetAdapter -IncludeHidden | Where-Object {$_.Name -like 'Marko-*' -or $_.Name -eq 'MarkoV1ForwardTun'}).Count){throw 'old Marko adapter exists; inspect it before recovery'}
if(@(Get-NetIPAddress | Where-Object {$_.IPAddress -like '172.31.255.*' -or $_.IPAddress -like 'fd7a:6d61:726b:ffff:*'}).Count){throw 'capture address collision'}`, nil)
		if err != nil {
			return nil, err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	r := &ring{dll: windows.NewLazyDLL(filepath.Join(filepath.Dir(exe), "wintun.dll"))}
	if err = r.dll.Load(); err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	name := "Marko-" + hex.EncodeToString(nonce)
	n, _ := windows.UTF16PtrFromString(name)
	kind, _ := windows.UTF16PtrFromString("MarkoForward")
	r.adapter, err = r.call("WintunCreateAdapter", uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(kind)), 0)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (io.ReadWriteCloser, error) { r.Close(); return nil, e }
	r.session, err = r.call("WintunStartSession", r.adapter, 0x800000)
	if err != nil {
		return fail(err)
	}
	event, err := r.call("WintunGetReadWaitEvent", r.session)
	if err != nil {
		return fail(err)
	}
	r.event = windows.Handle(event)
	strs := make([]string, len(routes))
	for i, p := range routes {
		strs[i] = p.String()
	}
	if egress != "" {
		if _, err = capture.CompleteOwned(r, func() error {
			_, e := powershell(routeScript, map[string]any{"Name": name, "Routes": strs, "V4": u.IPv4, "V6": u.IPv6})
			return e
		}); err != nil {
			return nil, err
		}
	}
	// On route failure CloseAdapter removes only this freshly created interface.
	return r, nil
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
