package topology

import (
	"net/netip"
	"testing"
)

func TestAssociateAndManualCandidateMatchesNativeModel(t *testing.T) {
	model := []AdapterEvidence{
		{
			Name: "WLAN", Index: 6, Guid: "{11111111-1111-1111-1111-111111111111}",
			InterfaceType: 71, Physical: true, Up: true,
		},
		{
			Name: "vEthernet (Bridge)", Index: 22, Guid: "{22222222-2222-2222-2222-222222222222}",
			Component: "vms_mp", InterfaceType: 6, Physical: false, Up: true, IPv4: true, IPv6: true,
			Lower: []uint32{6},
		},
		{
			Name: "vEthernet (MissingLower)", Index: 23, Guid: "{33333333-3333-3333-3333-333333333333}",
			Component: "vms_mp", InterfaceType: 6, Physical: false, Up: true, IPv4: true,
			Lower: []uint32{999},
		},
		{
			Name: "Loopback", Index: 1, Guid: "{44444444-4444-4444-4444-444444444444}",
			InterfaceType: 24, Physical: false, Up: true, IPv4: true,
		},
	}

	adapters, assocs, mgmtCount := BuildAdapters(model)
	if mgmtCount != 2 {
		t.Fatalf("expected 2 vms_mp adapters, got %d", mgmtCount)
	}
	if len(assocs) != 3 {
		t.Fatalf("expected 3 non-physical associations, got %d", len(assocs))
	}

	candidates, rejected, err := Evaluate(adapters)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if len(candidates) != 2 {
		t.Fatalf("expected 2 candidates (verified bridge + manual missing-lower), got %+v", candidates)
	}
	if candidates[0].Index != 22 || candidates[0].Manual || len(candidates[0].Carrier) != 1 || candidates[0].Carrier[0] != "WLAN" {
		t.Fatalf("unexpected verified bridge candidate: %+v", candidates[0])
	}
	if candidates[1].Index != 23 || !candidates[1].Manual || candidates[1].Reason != "stack-member-missing" {
		t.Fatalf("unexpected manual candidate: %+v", candidates[1])
	}
	if len(rejected) != 2 {
		t.Fatalf("expected 2 rejected adapters, got %+v", rejected)
	}
}

func TestAssociateRejectsCyclesAndDuplicateIndex(t *testing.T) {
	cyclic := []AdapterEvidence{
		{
			Name: "A", Index: 10, Guid: "{11111111-1111-1111-1111-111111111111}",
			Component: "ms_bridge", InterfaceType: 6, Up: true, IPv4: true, Lower: []uint32{11},
		},
		{
			Name: "B", Index: 11, Guid: "{22222222-2222-2222-2222-222222222222}",
			Component: "ms_bridge", InterfaceType: 6, Up: true, Lower: []uint32{10},
		},
	}
	a := Associate(cyclic[0], cyclic)
	if a.Verified || a.Reason != "interface-stack-cycle" {
		t.Fatalf("expected cycle rejection, got %+v", a)
	}
	if ManualCandidate(cyclic[0], cyclic) {
		t.Fatal("cyclic adapter must not be a manual candidate")
	}

	dup := []AdapterEvidence{cyclic[0], cyclic[0]}
	if r := Associate(dup[0], dup); r.Verified || r.Reason != "duplicate-interface-index" {
		t.Fatalf("expected duplicate-interface-index, got %+v", r)
	}
}

func TestAddressRouteStaleAndCollisionFilters(t *testing.T) {
	if !ValidUsableAddress(netip.MustParseAddr("192.168.1.20"), false, 4) {
		t.Fatal("expected preferred private IPv4 to be usable")
	}
	if ValidUsableAddress(netip.MustParseAddr("169.254.1.10"), false, 4) {
		t.Fatal("APIPA IPv4 must be rejected")
	}
	if ValidUsableAddress(netip.MustParseAddr("192.168.1.20"), false, 3) {
		t.Fatal("non-preferred DAD state must be rejected")
	}
	if ValidUsableAddress(netip.MustParseAddr("fe80::1"), true, 4) {
		t.Fatal("IPv6 link-local must be rejected")
	}
	if !ValidUsableAddress(netip.MustParseAddr("2408:80f1::1"), true, 4) {
		t.Fatal("global IPv6 must be accepted")
	}
	if !IsDefaultRoute(netip.MustParsePrefix("0.0.0.0/0"), netip.MustParseAddr("192.168.1.1"), false) {
		t.Fatal("IPv4 default route must match")
	}
	if IsDefaultRoute(netip.MustParsePrefix("0.0.0.0/0"), netip.MustParseAddr("0.0.0.0"), false) {
		t.Fatal("on-link 0.0.0.0 nexthop must not match default gateway")
	}
	if !IsDefaultRoute(netip.MustParsePrefix("::/0"), netip.MustParseAddr("fe80::1"), true) {
		t.Fatal("IPv6 default route with link-local gateway must match")
	}
	if !IsStaleAdapter("Interconn-abc") || !IsStaleAdapter("MarkoV1ForwardTun") || IsStaleAdapter("Ethernet") {
		t.Fatal("stale adapter classification mismatch")
	}
	if !IsCollisionAddress(netip.MustParseAddr("172.31.255.1")) || !IsCollisionAddress(netip.MustParseAddr("fd7a:6d61:726b:ffff::1")) || IsCollisionAddress(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("collision address classification mismatch")
	}
}
