package topology

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSharedSlotIgnoresForeignWGNotRequestedIdentity(t *testing.T) {
	const foreign = "{E33F0EED-A595-FB27-612C-144A3F479565}"
	const name = "Interconn-0123456789abcdef0123456789abcdef"
	guid, err := SharedGUID(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, up := range []bool{false, true} {
		for _, alias := range []string{"wg0", "WG0", "wg13", "VPN"} {
			a := Adapter{Name: alias, Guid: foreign, Up: up, Index: 73}
			if IsStaleAdapter(alias) || CheckSharedSlot(name, []Adapter{a}) != nil {
				t.Fatalf("foreign %s blocked shared creation (up=%t)", alias, up)
			}
			if err := CheckRelease(name, []Adapter{a}, []PnPDevice{{
				InstanceID: "SWD\\WINTUN\\" + foreign, Present: true, WintunName: alias,
			}}); err != nil {
				t.Fatal(err)
			}
			for _, collision := range []Adapter{
				{Name: strings.ToLower(name), Guid: foreign, Up: up, Index: 74},
				{Name: alias, Guid: strings.ToUpper(guid), Up: up, Index: 74},
			} {
				if CheckSharedSlot(name, []Adapter{a, collision}) == nil {
					t.Fatal("accepted shared alias or GUID collision")
				}
			}
		}
	}
	if CheckSharedSlot("wg0", nil) == nil {
		t.Fatal("a profile name must not become the owned target")
	}
}

func TestPrivateClaimsByResourcesNotNames(t *testing.T) {
	for _, pair := range [][2]string{{"10.9.8.7/32", "10.9.8.0/24"}, {"fd00::7/128", "fd00::/64"}} {
		addr, route := netip.MustParsePrefix(pair[0]), netip.MustParsePrefix(pair[1])
		c := NewPrivateClaims(11, []netip.Prefix{addr}, []netip.Prefix{route})
		for _, test := range []struct {
			row     InterfaceRow
			wantErr bool
		}{
			{InterfaceRow{LUID: 11, Index: 12}, false},
			{InterfaceRow{LUID: 22, Index: 73, Name: "wg0", Down: true}, false},
			{InterfaceRow{LUID: 22, Index: 73, Name: "wg0"}, true},
			{InterfaceRow{LUID: 22, Index: 73, Name: "Ethernet"}, true},
			{InterfaceRow{LUID: 22, Index: 0}, true},
		} {
			r := test.row
			rows := map[uint64]InterfaceRow{r.LUID: r}
			if err := c.CheckAddress(rows, r.LUID, r.Index, addr.Addr()); (err != nil) != test.wantErr {
				t.Fatalf("address %+v: %v", test, err)
			}
			if err := c.CheckRoute(rows, r.LUID, r.Index, route); (err != nil) != test.wantErr {
				t.Fatalf("route %+v: %v", test, err)
			}
			if c.CheckAddress(rows, r.LUID, r.Index, addr.Addr().Next()) != nil ||
				c.CheckRoute(rows, r.LUID, r.Index, netip.PrefixFrom(route.Addr(), 0)) != nil {
				t.Fatal("unrelated IP or default route blocked startup")
			}
			if c.CheckRoute(rows, r.LUID, 98, route) == nil || c.CheckAddress(nil, r.LUID, r.Index, addr.Addr()) == nil {
				t.Fatal("ambiguous network identity")
			}
		}
	}
}
