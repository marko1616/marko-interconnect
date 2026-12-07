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
