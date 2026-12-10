package capture

import (
	"encoding/binary"
	"net/netip"
)

const (
	tcp4RowSize = 24
	tcp6RowSize = 56
	udp4RowSize = 12
	udp6RowSize = 28
)

func tableRowCount(buf []byte, rowSize int) int {
	if len(buf) < 4 || rowSize <= 0 {
		return 0
	}
	n := int(binary.LittleEndian.Uint32(buf[:4]))
	maxRows := (len(buf) - 4) / rowSize
	if n <= 0 || maxRows <= 0 {
		return 0
	}
	if n > maxRows {
		n = maxRows
	}
	return n
}

func matchTcp4Pid(buf []byte, source netip.AddrPort) (uint32, bool) {
	wantAddr := source.Addr().As4()
	wantPort := source.Port()
	n := tableRowCount(buf, tcp4RowSize)
	for i := 0; i < n; i++ {
		row := buf[4+i*tcp4RowSize : 4+(i+1)*tcp4RowSize]
		// MIB_TCPROW_OWNER_PID: dwState(0..4), dwLocalAddr(4..8), dwLocalPort(8..12),
		// dwRemoteAddr(12..16), dwRemotePort(16..20), dwOwningPid(20..24)
		if [4]byte(row[4:8]) == wantAddr && binary.BigEndian.Uint16(row[8:10]) == wantPort {
			return binary.LittleEndian.Uint32(row[20:24]), true
		}
	}
	return 0, false
}

func matchTcp6Pid(buf []byte, source netip.AddrPort) (uint32, bool) {
	wantAddr := source.Addr().As16()
	wantPort := source.Port()
	n := tableRowCount(buf, tcp6RowSize)
	for i := 0; i < n; i++ {
		row := buf[4+i*tcp6RowSize : 4+(i+1)*tcp6RowSize]
		// MIB_TCP6ROW_OWNER_PID: ucLocalAddr(0..16), dwLocalScopeId(16..20),
		// dwLocalPort(20..24), ucRemoteAddr(24..40), dwRemoteScopeId(40..44),
		// dwRemotePort(44..48), dwState(48..52), dwOwningPid(52..56)
		if [16]byte(row[0:16]) == wantAddr && binary.BigEndian.Uint16(row[20:22]) == wantPort {
			return binary.LittleEndian.Uint32(row[52:56]), true
		}
	}
	return 0, false
}

func matchUdp4Pid(buf []byte, source netip.AddrPort) (uint32, bool) {
	wantAddr := source.Addr().As4()
	wantPort := source.Port()
	var unspec [4]byte
	var fallbackPid uint32
	hasFallback := false
	n := tableRowCount(buf, udp4RowSize)
	for i := 0; i < n; i++ {
		row := buf[4+i*udp4RowSize : 4+(i+1)*udp4RowSize]
		// MIB_UDPROW_OWNER_PID: dwLocalAddr(0..4), dwLocalPort(4..8), dwOwningPid(8..12)
		if binary.BigEndian.Uint16(row[4:6]) != wantPort {
			continue
		}
		addr := [4]byte(row[0:4])
		pid := binary.LittleEndian.Uint32(row[8:12])
		if addr == wantAddr {
			return pid, true
		}
		if addr == unspec && !hasFallback {
			fallbackPid = pid
			hasFallback = true
		}
	}
	return fallbackPid, hasFallback
}

func matchUdp6Pid(buf []byte, source netip.AddrPort) (uint32, bool) {
	wantAddr := source.Addr().As16()
	wantPort := source.Port()
	var unspec [16]byte
	var fallbackPid uint32
	hasFallback := false
	n := tableRowCount(buf, udp6RowSize)
	for i := 0; i < n; i++ {
		row := buf[4+i*udp6RowSize : 4+(i+1)*udp6RowSize]
		// MIB_UDP6ROW_OWNER_PID: ucLocalAddr(0..16), dwLocalScopeId(16..20),
		// dwLocalPort(20..24), dwOwningPid(24..28)
		if binary.BigEndian.Uint16(row[20:22]) != wantPort {
			continue
		}
		addr := [16]byte(row[0:16])
		pid := binary.LittleEndian.Uint32(row[24:28])
		if addr == wantAddr {
			return pid, true
		}
		if addr == unspec && !hasFallback {
			fallbackPid = pid
			hasFallback = true
		}
	}
	return fallbackPid, hasFallback
}
