package topology

import "strings"

// ShadowProof is only permission to leave an inert row alone when choosing a
// DIFFERENT name. It is not permission to delete or reuse this one.
type ShadowProof struct {
	name  string
	luid  uint64
	index uint32
}

type InterfaceRow struct {
	Name, GUID string
	LUID       uint64
	Index      uint32
	Down       bool
}

type ShadowSample struct {
	Name    string
	Rows    []InterfaceRow
	Exact   string
	Devices []PnPDevice
	// Set only after all dual-stack tables, DNS and collision checks succeed.
	StackEmpty bool
}

func (s ShadowSample) Prove() (ShadowProof, bool) {
	guid, err := SharedGUID(s.Name)
	if err != nil || !s.StackEmpty || s.Exact != "not_found" || s.Devices == nil {
		return ShadowProof{}, false
	}
	for _, d := range s.Devices {
		if d.NameError != nil || d.WintunName == "" || strings.EqualFold(d.WintunName, s.Name) || strings.EqualFold(d.InstanceID, "SWD\\WINTUN\\"+guid) {
			return ShadowProof{}, false
		}
	}
	var proof ShadowProof
	for _, r := range s.Rows {
		alias := strings.EqualFold(s.Name, r.Name)
		same := strings.EqualFold(guid, r.GUID)
		if !alias && !same {
			continue
		}
		if !alias || !same || !r.Down || r.Index == 0 || r.LUID == 0 || proof.name != "" {
			return ShadowProof{}, false
		}
		proof = ShadowProof{s.Name, r.LUID, r.Index}
	}
	for _, r := range s.Rows {
		if (r.Index == proof.index || r.LUID == proof.luid) && !strings.EqualFold(r.Name, proof.name) {
			return ShadowProof{}, false
		}
	}
	return proof, proof.name != ""
}

func (p ShadowProof) Stable(q ShadowProof) bool {
	return p.name != "" && p == q
}

// A zero proof with a successful query denotes absence. Any failed or
// inconsistent sample breaks the consecutive pair, including a new LUID.
type ReleaseWindow struct {
	previous ShadowProof
	absent   bool
}

func (w *ReleaseWindow) Observe(p ShadowProof, err error, deadline bool) string {
	if err != nil {
		*w = ReleaseWindow{}
		return ""
	}
	stable := w.previous.Stable(p)
	gone := p.name == ""
	twice := gone && w.absent
	w.previous = p
	w.absent = gone
	if twice {
		return "released"
	}
	if stable && deadline {
		return "detached"
	}
	return ""
}
