//go:build !windows

package capture

import "net/netip"

func lookupProcessInfo(string, netip.AddrPort) ProcessInfo {
	return ProcessInfo{}
}
