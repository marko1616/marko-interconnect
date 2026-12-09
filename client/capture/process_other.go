//go:build !windows

package capture

import "net/netip"

func lookupProcessName(string, netip.AddrPort) string {
	return ""
}
