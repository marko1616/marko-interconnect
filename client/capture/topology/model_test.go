package topology

import "testing"

func TestHyperVAndTunnel(t *testing.T) {
	all := []Adapter{{Name: "WLAN", Index: 4, Guid: "w", Up: true, Physical: true}, {Name: "vEthernet (Bridge)", Index: 9, Guid: "v", Up: true, IPv4: true, IPv6: true, External: true, ManagementOS: true, Members: []uint32{4}}, {Name: "tun0", Index: 20, Guid: "t", Up: true, IPv6: true}}
	c, e := Candidates(all)
	if e != nil || len(c) != 1 || c[0].Index != 9 || c[0].Carrier[0] != "WLAN" {
		t.Fatal(c, e)
	}
	for _, change := range []func([]Adapter){func(a []Adapter) { a[1].External = false }, func(a []Adapter) { a[1].ManagementOS = false }, func(a []Adapter) { a[0].Up = false }, func(a []Adapter) { a[1].Members = []uint32{20} }, func(a []Adapter) { a[1].Members = []uint32{99} }} {
		b := append([]Adapter{}, all...)
		change(b)
		c, e = Candidates(b)
		if e != nil || len(c) != 0 {
			t.Fatal(c, e)
		}
	}
	b := append(all, all[1])
	if _, e = Candidates(b); e == nil {
		t.Fatal("duplicate index accepted")
	}
}

func TestRejectionEvidenceUsesAcceptancePath(t *testing.T) {
	all := []Adapter{{Name: "WLAN", Index: 6, Guid: "w", Up: true, Physical: true}, {Name: "vEthernet (Bridge)", Index: 22, Guid: "v", Up: true, IPv4: true, IPv6: true, External: true, ManagementOS: true, Members: []uint32{6}}, {Name: "tun0", Index: 30, Guid: "t", Up: true, IPv6: true}}
	c, r, e := Evaluate(all)
	if e != nil || len(c) != 1 || c[0].Index != 22 || len(r) != 2 || r[0].Index != 6 || r[1].Index != 30 {
		t.Fatal(c, r, e)
	}
	all[1].External = false
	c, r, e = Evaluate(all)
	if e != nil || len(c) != 0 || len(r) != 3 || r[1].Reason == "" {
		t.Fatal(c, r, e)
	}
}

func TestNativeStackChoicesNotMacTieBreak(t *testing.T) {
	all := []Adapter{
		{Name: "WLAN", Index: 6, Guid: "w", Physical: true, Up: true},
		{Name: "network bridge", Index: 12, Guid: "b", Up: true, StackVerified: true, Members: []uint32{6}},
		{Name: "vEthernet (Bridge)", Index: 22, Guid: "v", Up: true, IPv4: true, IPv6: true, StackVerified: true, Members: []uint32{6}},
		{Name: "tun0", Index: 55, Guid: "t", Up: true, IPv6: true},
	}
	c, r, e := Evaluate(all)
	if e != nil || len(c) != 1 || c[0].Index != 22 || len(r) != 3 {
		t.Fatal(c, r, e)
	}
	all[1].IPv4 = true
	c, _, e = Evaluate(all)
	if e != nil || len(c) != 2 || c[0].Index != 12 || c[1].Index != 22 {
		t.Fatal(c, e)
	}
	all[2].StackVerified = false
	c, _, e = Evaluate(all)
	if e != nil || len(c) != 1 || c[0].Index != 12 {
		t.Fatal(c, e)
	}
}

func TestReportedMissingMemberManualCandidate(t *testing.T) {
	all := []Adapter{
		{Name: "WLAN", Index: 6, Guid: "w", Physical: true, Up: true},
		{Name: "network bridge", Index: 12, Guid: "b", Up: true},
		{Name: "vEthernet (Bridge)", Index: 22, Guid: "v", Up: true, IPv4: true, IPv6: true, ManualCandidate: true, AssociationReason: "stack-member-missing"},
		{Name: "tun0", Index: 55, Guid: "t", Up: true, IPv6: true},
		{Name: "wg0", Index: 88, Guid: "g", Up: true, IPv6: true},
	}
	c, r, e := Evaluate(all)
	if e != nil || len(c) != 1 || c[0].Index != 22 || !c[0].Manual || len(c[0].Carrier) != 0 || len(r) != 4 {
		t.Fatal(c, r, e)
	}
	// The same candidate enumeration is used by --topology, --probe and openRing.
	again, e := Candidates(all)
	if e != nil || len(again) != 1 || again[0].Name != c[0].Name {
		t.Fatal(again, e)
	}
	all[2].AssociationReason = "interface-stack-cycle"
	c, _, e = Evaluate(all)
	if e != nil || len(c) != 0 {
		t.Fatal(c, e)
	}
}
