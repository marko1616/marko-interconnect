package topology

import (
	"errors"
	"strings"
	"testing"
)

func TestSocketBindPlanWinsockSpec(t *testing.T) {
	// Reported host interface index 22 (0x00000016).
	v4, err := SocketBindPlan(WinAFInet, 22)
	if err != nil {
		t.Fatal(err)
	}
	if v4.Family != WinAFInet || v4.Level != WinIPProtoIP || v4.Option != WinIPUnicastIf || v4.OptionName != "IP_UNICAST_IF" || v4.ByteOrder != "network" {
		t.Fatalf("unexpected IPv4 spec: %+v", v4)
	}
	if v4.Value != [4]byte{0x00, 0x00, 0x00, 0x16} {
		t.Fatalf("IP_UNICAST_IF must use network byte order, got %x", v4.Value)
	}

	v6, err := SocketBindPlan(WinAFInet6, 22)
	if err != nil {
		t.Fatal(err)
	}
	if v6.Family != WinAFInet6 || v6.Level != WinIPProtoIPv6 || v6.Option != WinIPv6UnicastIf || v6.OptionName != "IPV6_UNICAST_IF" || v6.ByteOrder != "host" {
		t.Fatalf("unexpected IPv6 spec: %+v", v6)
	}
	if v6.Value != [4]byte{0x16, 0x00, 0x00, 0x00} {
		t.Fatalf("IPV6_UNICAST_IF must use host (little-endian x64) byte order, got %x", v6.Value)
	}

	// Multi-byte index distinguishes network vs host byte order unambiguously.
	v4Multi, err := SocketBindPlan(WinAFInet, 0x01020304)
	if err != nil || v4Multi.Value != [4]byte{0x01, 0x02, 0x03, 0x04} {
		t.Fatalf("v4 multi-byte mismatch: %+v %v", v4Multi, err)
	}
	v6Multi, err := SocketBindPlan(WinAFInet6, 0x01020304)
	if err != nil || v6Multi.Value != [4]byte{0x04, 0x03, 0x02, 0x01} {
		t.Fatalf("v6 multi-byte mismatch: %+v %v", v6Multi, err)
	}

	// Index 0 means unbound/unspecified in Winsock and must be rejected.
	if _, err := SocketBindPlan(WinAFInet, 0); err == nil {
		t.Fatal("index 0 accepted for IPv4")
	}
	if _, err := SocketBindPlan(WinAFInet6, 0); err == nil {
		t.Fatal("index 0 accepted for IPv6")
	}
	if _, err := SocketBindPlan(99, 22); err == nil {
		t.Fatal("unknown family accepted")
	}
}

func TestApplySocketChecksPerFamilyDecisions(t *testing.T) {
	base := []Candidate{{Name: "vEthernet (Bridge)", Index: 22, Guid: "g22", IPv4: true, IPv6: true, Manual: true, Reason: "stack-member-missing"}}

	// Case 1: Both IPv4 and IPv6 succeed -> dual-stack preserved, zero warnings.
	calls := [][2]int{}
	good, rej, warn := ApplySocketChecks(base, nil, func(family int, index uint32) error {
		calls = append(calls, [2]int{family, int(index)})
		return nil
	})
	if len(good) != 1 || !good[0].IPv4 || !good[0].IPv6 || len(rej) != 0 || len(warn) != 0 {
		t.Fatalf("dual-stack pass failed: %+v %+v %+v", good, rej, warn)
	}
	if len(calls) != 2 || calls[0] != [2]int{WinAFInet, 22} || calls[1] != [2]int{WinAFInet6, 22} {
		t.Fatalf("unexpected calls: %+v", calls)
	}

	// Case 2: IPv4 succeeds, IPv6 genuinely fails -> IPv4-only, never pretends IPv6 works.
	good, rej, warn = ApplySocketChecks(base, nil, func(family int, index uint32) error {
		if family == WinAFInet6 {
			return errors.New("IPV6_UNICAST_IF: WSAENETUNREACH")
		}
		return nil
	})
	if len(good) != 1 || !good[0].IPv4 || good[0].IPv6 || good[0].IPv6Error == "" || len(rej) != 0 || len(warn) != 1 {
		t.Fatalf("v4-only fallback failed: %+v %+v %+v", good, rej, warn)
	}
	if !strings.Contains(warn[0], "enables IPv4 only") {
		t.Fatalf("warning missing concrete impact: %q", warn[0])
	}

	// Case 3: IPv6-only candidate never probes IPv4 and succeeds on IPv6 alone.
	v6Only := []Candidate{{Name: "vEthernet (Bridge)", Index: 22, Guid: "g22", IPv4: false, IPv6: true}}
	calls = nil
	good, rej, warn = ApplySocketChecks(v6Only, nil, func(family int, index uint32) error {
		calls = append(calls, [2]int{family, int(index)})
		if family == WinAFInet {
			t.Fatal("IPv6-only candidate must not call IPv4 confirm")
		}
		return nil
	})
	if len(good) != 1 || good[0].IPv4 || !good[0].IPv6 || len(rej) != 0 || len(warn) != 0 || len(calls) != 1 {
		t.Fatalf("v6-only check failed: %+v %+v %+v %+v", good, rej, warn, calls)
	}

	// Case 4: Both families fail -> rejected with both reasons, zero candidates.
	good, rej, warn = ApplySocketChecks(base, nil, func(family int, index uint32) error {
		if family == WinAFInet {
			return errors.New("v4 err")
		}
		return errors.New("v6 err")
	})
	if len(good) != 0 || len(rej) != 1 || !strings.Contains(rej[0].Reason, "v4 err") || !strings.Contains(rej[0].Reason, "v6 err") || len(warn) != 0 {
		t.Fatalf("both-fail rejection mismatch: %+v %+v %+v", good, rej, warn)
	}
}
