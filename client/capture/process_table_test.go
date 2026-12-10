package capture

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestExtendedTableEmptyAndTruncatedNeverPanic(t *testing.T) {
	v4 := netip.MustParseAddrPort("172.31.255.1:54321")
	v6 := netip.MustParseAddrPort("[fd7a:6d61:726b:ffff::1]:54321")

	// Exactly the 4-byte empty table buffer that panicked upstream winiphlpapi (&table[4]).
	empty4 := make([]byte, 4)
	cases := [][]byte{
		nil,
		{},
		{0, 0},
		empty4,
		// Bogus count larger than buffer length must clamp safely.
		{0xFF, 0x00, 0x00, 0x00, 1, 2, 3},
	}
	for _, buf := range cases {
		if _, ok := matchTcp4Pid(buf, v4); ok {
			t.Fatalf("unexpected tcp4 match on %x", buf)
		}
		if _, ok := matchTcp6Pid(buf, v6); ok {
			t.Fatalf("unexpected tcp6 match on %x", buf)
		}
		if _, ok := matchUdp4Pid(buf, v4); ok {
			t.Fatalf("unexpected udp4 match on %x", buf)
		}
		if _, ok := matchUdp6Pid(buf, v6); ok {
			t.Fatalf("unexpected udp6 match on %x", buf)
		}
	}
}

func TestExtendedTableMatchesPid(t *testing.T) {
	// TCP4 row
	buf4 := make([]byte, 4+tcp4RowSize)
	binary.LittleEndian.PutUint32(buf4[0:4], 1)
	copy(buf4[4+4:4+8], []byte{172, 31, 255, 1})
	binary.BigEndian.PutUint16(buf4[4+8:4+10], 54321)
	binary.LittleEndian.PutUint32(buf4[4+20:4+24], 4242)
	if pid, ok := matchTcp4Pid(buf4, netip.MustParseAddrPort("172.31.255.1:54321")); !ok || pid != 4242 {
		t.Fatalf("expected tcp4 pid 4242, got (%d, %v)", pid, ok)
	}

	// TCP6 row
	src6 := netip.MustParseAddrPort("[fd7a:6d61:726b:ffff::1]:60001")
	a6 := src6.Addr().As16()
	buf6 := make([]byte, 4+tcp6RowSize)
	binary.LittleEndian.PutUint32(buf6[0:4], 1)
	copy(buf6[4:20], a6[:])
	binary.BigEndian.PutUint16(buf6[4+20:4+22], 60001)
	binary.LittleEndian.PutUint32(buf6[4+52:4+56], 6060)
	if pid, ok := matchTcp6Pid(buf6, src6); !ok || pid != 6060 {
		t.Fatalf("expected tcp6 pid 6060, got (%d, %v)", pid, ok)
	}

	// UDP4 row with 0.0.0.0 wildcard fallback
	bufU4 := make([]byte, 4+udp4RowSize)
	binary.LittleEndian.PutUint32(bufU4[0:4], 1)
	binary.BigEndian.PutUint16(bufU4[4+4:4+6], 5353)
	binary.LittleEndian.PutUint32(bufU4[4+8:4+12], 7777)
	if pid, ok := matchUdp4Pid(bufU4, netip.MustParseAddrPort("172.31.255.1:5353")); !ok || pid != 7777 {
		t.Fatalf("expected udp4 fallback pid 7777, got (%d, %v)", pid, ok)
	}
}
