package topology

import (
	"errors"
	"testing"
	"time"
)

func TestWGIdentity(t *testing.T) {
	a := Adapter{Name: "wg0", Index: 71, Guid: "{abc}"}
	d := PnPDevice{InstanceID: `SWD\WINTUN\{abc}`, WintunName: "wg0", Description: "InterconnWG Tunnel"}
	if err := CheckWGDevice(a, d, "{ABC}"); err != nil {
		t.Fatal(err)
	}
	if CheckWGDevice(a, d, "{xyz}") == nil {
		t.Fatal("different device")
	}
	for _, change := range []func(*PnPDevice){
		func(x *PnPDevice) { x.Description = "WireGuard Tunnel" },
		func(x *PnPDevice) { x.WintunName = "wg1" },
		func(x *PnPDevice) { x.InstanceID = `ROOT\NET\0001` },
	} {
		bad := d
		change(&bad)
		if CheckWGDevice(a, bad, a.Guid) == nil {
			t.Fatal(bad)
		}
	}
	for _, rows := range [][]Adapter{{a, a}, {{Name: "wg0", Index: 71, Guid: a.Guid, Up: true}}, {{Name: "wg0", Index: 71, Guid: a.Guid, Physical: true}}, {{Name: "wg0", Index: 71}}} {
		if _, err := DownWG(rows, a.Name); err == nil {
			t.Fatal(rows)
		}
	}
}
func TestWGDelayedRemoval(t *testing.T) {
	a := Adapter{Name: "wg0", Index: 71, Guid: "{a}"}
	for _, tc := range []struct {
		name    string
		delay   int
		changed bool
		fail    bool
		want    int
	}{
		{"gone", 0, false, false, 1}, {"slow", 4, false, false, 5}, {"timeout", 30, false, false, 21}, {"replacement", 2, true, false, 3}, {"inventory", 1, false, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			err := AwaitWGRemoval(a, func() ([]Adapter, error) {
				reads++
				if reads <= tc.delay {
					return []Adapter{a}, nil
				}
				if tc.fail {
					return nil, errors.New("no inventory")
				}
				if tc.changed {
					b := a
					b.Guid = "{b}"
					return []Adapter{b}, nil
				}
				return nil, nil
			}, func(time.Duration) {})
			if reads != tc.want || (err != nil) != (tc.fail || tc.changed || tc.delay > 20) {
				t.Fatalf("reads=%d err=%v", reads, err)
			}
		})
	}
}
