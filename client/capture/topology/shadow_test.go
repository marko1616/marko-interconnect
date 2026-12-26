package topology

import (
	"errors"
	"testing"
)

func TestShadowIsNotPermissionToReuse(t *testing.T) {
	name := "Interconn-919f38739884fadb507db4033f5e5521"
	guid, _ := SharedGUID(name)
	r := InterfaceRow{name, guid, 14918723521478656, 12, true}
	s := ShadowSample{name, []InterfaceRow{r}, "not_found", []PnPDevice{}, true}
	p, ok := s.Prove()
	if !ok || !p.Stable(p) {
		t.Fatal("V2 sample did not qualify")
	}
	for i, mutate := range []func(*ShadowSample){
		func(s *ShadowSample) { s.Rows = nil }, func(s *ShadowSample) { s.Rows[0].GUID = "renamed" },
		func(s *ShadowSample) { s.Rows[0].Name = "reused" }, func(s *ShadowSample) { s.Rows[0].Down = false },
		func(s *ShadowSample) { s.Rows[0].Index = 0 }, func(s *ShadowSample) { s.Rows[0].LUID = 0 },
		func(s *ShadowSample) { s.Rows = append(s.Rows, r) }, func(s *ShadowSample) { s.StackEmpty = false },
		func(s *ShadowSample) { s.Exact = "opened" }, func(s *ShadowSample) { s.Exact = "unknown" },
		func(s *ShadowSample) { s.Devices = nil }, func(s *ShadowSample) { s.Devices = []PnPDevice{{NameError: errors.New("unknown")}} },
		func(s *ShadowSample) { s.Devices = []PnPDevice{{WintunName: name}} },
		func(s *ShadowSample) {
			s.Devices = []PnPDevice{{WintunName: "other", InstanceID: "SWD\\WINTUN\\" + guid}}
		},
		func(s *ShadowSample) { s.Rows = append(s.Rows, InterfaceRow{Name: "other", Index: r.Index}) },
		func(s *ShadowSample) { s.Rows = append(s.Rows, InterfaceRow{Name: "other", LUID: r.LUID}) },
		func(s *ShadowSample) { s.Name = "wg0" },
	} {
		bad := s
		bad.Rows = []InterfaceRow{r}
		mutate(&bad)
		if _, ok := bad.Prove(); ok {
			t.Fatalf("unsafe evidence accepted %d", i)
		}
	}
	s.Rows[0].LUID++
	q, _ := s.Prove()
	if p.Stable(q) {
		t.Fatal("LUID reuse")
	}
	type sample struct {
		proof ShadowProof
		err   error
	}
	probes := []sample{{}, {p, nil}, {q, nil}, {ShadowProof{}, errors.New("unknown")}}
	for i, a := range probes {
		for j, b := range probes {
			for _, expired := range []bool{true, false} {
				var w ReleaseWindow
				if w.Observe(a.proof, a.err, false) != "" {
					t.Fatal("one sample")
				}
				want := ""
				if i == 0 && j == 0 {
					want = "released"
				} else if expired && i == j && (i == 1 || i == 2) {
					want = "detached"
				}
				if got := w.Observe(b.proof, b.err, expired); got != want {
					t.Fatalf("sequence %d/%d deadline %t: %q", i, j, expired, got)
				}
			}
		}
	}
}
