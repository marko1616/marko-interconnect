//go:build windows

package capture

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/winiphlpapi"
	"golang.org/x/sys/windows"
)

const (
	pidCacheTTL     = 2 * time.Second
	pidCacheMaxSize = 256
)

type pidCacheEntry struct {
	name string
	at   time.Time
}

var (
	processTableOnce  sync.Once
	processTableReady bool

	pidCacheMu sync.Mutex
	pidCache   = make(map[uint32]pidCacheEntry, 64)
)

func ensureProcessTable() bool {
	processTableOnce.Do(func() {
		if err := winiphlpapi.LoadExtendedTable(); err != nil {
			fmt.Fprintf(os.Stderr, "tun_event utc=%s flow=0 event=process_table_unavailable err=%v\n", time.Now().UTC().Format(time.RFC3339Nano), err)
			return
		}
		processTableReady = true
	})
	return processTableReady
}

func lookupProcessName(network string, source netip.AddrPort) string {
	if !source.IsValid() || !ensureProcessTable() {
		return ""
	}
	pid, err := winiphlpapi.FindPid(network, source)
	if err != nil {
		return ""
	}
	return resolvePidName(pid)
}

func resolvePidName(pid uint32) string {
	switch pid {
	case 0:
		return "System Idle Process"
	case 4:
		return "System"
	}
	now := time.Now()
	pidCacheMu.Lock()
	if entry, ok := pidCache[pid]; ok && now.Sub(entry.at) < pidCacheTTL {
		pidCacheMu.Unlock()
		return entry.name
	}
	pidCacheMu.Unlock()

	name := queryPidImageBase(pid)
	if name == "" {
		return ""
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
	pidCache[pid] = pidCacheEntry{name: name, at: now}
	pidCacheMu.Unlock()
	return name
}

func queryPidImageBase(pid uint32) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)
	size := uint32(syscall.MAX_LONG_PATH)
	buf := make([]uint16, syscall.MAX_LONG_PATH)
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return ""
	}
	return sanitizeProcessName(windows.UTF16ToString(buf[:size]))
}
