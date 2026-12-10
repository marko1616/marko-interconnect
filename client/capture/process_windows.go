//go:build windows

package capture

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pidCacheTTL     = 2 * time.Second
	pidCacheMaxSize = 256

	tcpTableOwnerPidConnections = 4
	udpTableOwnerPid            = 1
)

type pidCacheEntry struct {
	info ProcessInfo
	at   time.Time
}

var (
	modIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")

	processTableOnce  sync.Once
	processTableReady bool

	pidCacheMu sync.Mutex
	pidCache   = make(map[uint32]pidCacheEntry, 64)
)

func ensureProcessTable() bool {
	processTableOnce.Do(func() {
		if err := procGetExtendedTcpTable.Find(); err != nil {
			fmt.Fprintf(os.Stderr, "tun_event utc=%s flow=0 event=process_table_unavailable err=%v\n", time.Now().UTC().Format(time.RFC3339Nano), err)
			return
		}
		if err := procGetExtendedUdpTable.Find(); err != nil {
			fmt.Fprintf(os.Stderr, "tun_event utc=%s flow=0 event=process_table_unavailable err=%v\n", time.Now().UTC().Format(time.RFC3339Nano), err)
			return
		}
		processTableReady = true
	})
	return processTableReady
}

func fetchExtendedTable(proc *windows.LazyProc, family uint32, tableClass uint32) ([]byte, bool) {
	addr := proc.Addr()
	var size uint32
	r, _, _ := syscall.SyscallN(
		addr,
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		uintptr(tableClass),
		0,
	)
	runtime.KeepAlive(&size)
	if syscall.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER || size < 4 {
		return nil, false
	}
	for attempt := 0; attempt < 4; attempt++ {
		if size < 4 || size > 64*1024*1024 {
			return nil, false
		}
		buf := make([]byte, size)
		r, _, _ = syscall.SyscallN(
			addr,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(family),
			uintptr(tableClass),
			0,
		)
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&size)
		if r == 0 {
			return buf, true
		}
		if syscall.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
			return nil, false
		}
	}
	return nil, false
}

func findPidInTable(network string, source netip.AddrPort) (uint32, bool) {
	isV4 := source.Addr().Is4()
	switch network {
	case "tcp":
		if isV4 {
			buf, ok := fetchExtendedTable(procGetExtendedTcpTable, windows.AF_INET, tcpTableOwnerPidConnections)
			if !ok {
				return 0, false
			}
			return matchTcp4Pid(buf, source)
		}
		buf, ok := fetchExtendedTable(procGetExtendedTcpTable, windows.AF_INET6, tcpTableOwnerPidConnections)
		if !ok {
			return 0, false
		}
		return matchTcp6Pid(buf, source)
	case "udp":
		if isV4 {
			buf, ok := fetchExtendedTable(procGetExtendedUdpTable, windows.AF_INET, udpTableOwnerPid)
			if !ok {
				return 0, false
			}
			return matchUdp4Pid(buf, source)
		}
		buf, ok := fetchExtendedTable(procGetExtendedUdpTable, windows.AF_INET6, udpTableOwnerPid)
		if !ok {
			return 0, false
		}
		return matchUdp6Pid(buf, source)
	default:
		return 0, false
	}
}

func lookupProcessInfo(network string, source netip.AddrPort) (info ProcessInfo) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "tun_event utc=%s flow=0 event=process_lookup_panic err=%v\n", time.Now().UTC().Format(time.RFC3339Nano), r)
			info = ProcessInfo{}
		}
	}()
	if !source.IsValid() || !ensureProcessTable() {
		return ProcessInfo{}
	}
	pid, ok := findPidInTable(network, source)
	if !ok {
		return ProcessInfo{}
	}
	return resolvePidInfo(pid)
}

func resolvePidInfo(pid uint32) ProcessInfo {
	switch pid {
	case 0:
		return ProcessInfo{Name: "System Idle Process"}
	case 4:
		return ProcessInfo{Name: "System"}
	}
	now := time.Now()
	pidCacheMu.Lock()
	if entry, ok := pidCache[pid]; ok && now.Sub(entry.at) < pidCacheTTL {
		pidCacheMu.Unlock()
		return entry.info
	}
	pidCacheMu.Unlock()

	info := queryPidImageInfo(pid)
	if info.Name == "" {
		return ProcessInfo{}
	}

	pidCacheMu.Lock()
	if len(pidCache) >= pidCacheMaxSize {
		for k, v := range pidCache {
			if now.Sub(v.at) >= pidCacheTTL {
				delete(pidCache, k)
			}
		}
		if len(pidCache) >= pidCacheMaxSize {
			clear(pidCache)
		}
	}
	pidCache[pid] = pidCacheEntry{info: info, at: now}
	pidCacheMu.Unlock()
	return info
}

func queryPidImageInfo(pid uint32) ProcessInfo {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ProcessInfo{}
	}
	defer windows.CloseHandle(handle)
	size := uint32(syscall.MAX_LONG_PATH)
	buf := make([]uint16, syscall.MAX_LONG_PATH)
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return ProcessInfo{}
	}
	rawPath := windows.UTF16ToString(buf[:size])
	return ProcessInfo{
		Name: sanitizeProcessName(rawPath),
		Path: sanitizeProcessPath(rawPath),
	}
}
