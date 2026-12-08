package topology

import (
	"encoding/binary"
	"fmt"
)

// Windows Winsock2 constants (ws2def.h / ws2ipdef.h).
const (
	WinAFInet        = 2
	WinAFInet6       = 23
	WinIPProtoIP     = 0
	WinIPProtoIPv6   = 41
	WinIPUnicastIf   = 31 // IP_UNICAST_IF: 4-byte interface index in network byte order
	WinIPv6UnicastIf = 31 // IPV6_UNICAST_IF: 4-byte interface index in host byte order
)

// SocketBindSpec describes the exact Winsock2 setsockopt arguments for binding
// a single address family to an interface index.
type SocketBindSpec struct {
	Family     int
	FamilyName string
	Level      int
	Option     int
	OptionName string
	ByteOrder  string
	Value      [4]byte
}

// SocketBindPlan returns the single-family Winsock2 setsockopt call required
// for index. AF_INET uses IPPROTO_IP/IP_UNICAST_IF in network byte order;
// AF_INET6 uses IPPROTO_IPV6/IPV6_UNICAST_IF in host byte order (little-endian
// on Windows x64) and never applies IPPROTO_IP options to an AF_INET6 socket
// whose default IPV6_V6ONLY is enabled on Windows.
func SocketBindPlan(family int, index uint32) (SocketBindSpec, error) {
	if index == 0 {
		return SocketBindSpec{}, fmt.Errorf("invalid interface index 0")
	}
	var raw [4]byte
	switch family {
	case WinAFInet:
		binary.BigEndian.PutUint32(raw[:], index)
		return SocketBindSpec{
			Family:     WinAFInet,
			FamilyName: "IPv4",
			Level:      WinIPProtoIP,
			Option:     WinIPUnicastIf,
			OptionName: "IP_UNICAST_IF",
			ByteOrder:  "network",
			Value:      raw,
		}, nil
	case WinAFInet6:
		binary.LittleEndian.PutUint32(raw[:], index)
		return SocketBindSpec{
			Family:     WinAFInet6,
			FamilyName: "IPv6",
			Level:      WinIPProtoIPv6,
			Option:     WinIPv6UnicastIf,
			OptionName: "IPV6_UNICAST_IF",
			ByteOrder:  "host",
			Value:      raw,
		}, nil
	default:
		return SocketBindSpec{}, fmt.Errorf("unsupported socket address family %d", family)
	}
}

// ApplySocketChecks confirms IPv4 and IPv6 socket binding independently for each
// candidate. A failed family is disabled honestly (never treated as available),
// while a working sibling family remains usable.
func ApplySocketChecks(candidates []Candidate, rejected []Rejection, confirm func(family int, index uint32) error) ([]Candidate, []Rejection, []string) {
	good := make([]Candidate, 0, len(candidates))
	outRejected := append([]Rejection(nil), rejected...)
	warnings := []string{}
	for _, c := range candidates {
		var err4, err6 error
		if c.IPv4 {
			if err4 = confirm(WinAFInet, c.Index); err4 != nil {
				c.IPv4 = false
				c.IPv4Error = err4.Error()
			}
		}
		if c.IPv6 {
			if err6 = confirm(WinAFInet6, c.Index); err6 != nil {
				c.IPv6 = false
				c.IPv6Error = err6.Error()
			}
		}
		if c.IPv4 || c.IPv6 {
			if err4 != nil {
				warnings = append(warnings, fmt.Sprintf(
					"%s (ifIndex %d) IPv4 socket bind failed (%v); impact: this uplink enables IPv6 only and will not bind or capture IPv4 traffic.",
					c.Name, c.Index, err4,
				))
			}
			if err6 != nil {
				warnings = append(warnings, fmt.Sprintf(
					"%s (ifIndex %d) IPv6 socket bind failed (%v); impact: this uplink enables IPv4 only and will not bind or capture IPv6 traffic.",
					c.Name, c.Index, err6,
				))
			}
			good = append(good, c)
		} else {
			reason := "socket bind failed"
			switch {
			case err4 != nil && err6 != nil:
				reason = fmt.Sprintf("both IPv4 and IPv6 socket binds failed (IPv4: %v; IPv6: %v)", err4, err6)
			case err4 != nil:
				reason = fmt.Sprintf("IPv4 socket bind failed (%v)", err4)
			case err6 != nil:
				reason = fmt.Sprintf("IPv6 socket bind failed (%v)", err6)
			}
			outRejected = append(outRejected, Rejection{Name: c.Name, Index: c.Index, Reason: reason})
		}
	}
	return good, outRejected, warnings
}
