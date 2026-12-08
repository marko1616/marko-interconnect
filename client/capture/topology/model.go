// Package topology validates observed L3 uplinks, never display-name heuristics.
package topology

import "fmt"

type Adapter struct {
	Name     string `json:"name"`
	Index    uint32 `json:"index"`
	Guid     string `json:"guid"`
	Up       bool   `json:"up"`
	Physical bool   `json:"physical"`
	IPv4     bool   `json:"ipv4"`
	IPv6     bool   `json:"ipv6"`
	// External switch and ManagementOS association are supplied by native Hyper-V APIs.
	External          bool     `json:"external"`
	ManagementOS      bool     `json:"management_os"`
	StackVerified     bool     `json:"stack_verified"`
	ManualCandidate   bool     `json:"manual_candidate"`
	AssociationReason string   `json:"association_reason"`
	Members           []uint32 `json:"members"`
}
type Candidate struct {
	Name      string   `json:"name"`
	Index     uint32   `json:"index"`
	Guid      string   `json:"guid"`
	IPv4      bool     `json:"ipv4"`
	IPv6      bool     `json:"ipv6"`
	Carrier   []string `json:"carrier"`
	Manual    bool     `json:"manual"`
	Reason    string   `json:"association_reason"`
	IPv4Error string   `json:"ipv4_bind_error,omitempty"`
	IPv6Error string   `json:"ipv6_bind_error,omitempty"`
}

type Rejection struct {
	Name   string `json:"name"`
	Index  uint32 `json:"index"`
	Reason string `json:"reason"`
}

func Candidates(all []Adapter) ([]Candidate, error) {
	c, _, e := Evaluate(all)
	return c, e
}

// Evaluate is the single validation path for acceptance AND UI rejection evidence.
func Evaluate(all []Adapter) ([]Candidate, []Rejection, error) {
	seen := map[uint32]bool{}
	byIndex := map[uint32]Adapter{}
	for _, a := range all {
		if a.Index == 0 || seen[a.Index] {
			return nil, nil, fmt.Errorf("ambiguous interface identity")
		}
		seen[a.Index] = true
		byIndex[a.Index] = a
	}
	result := []Candidate{}
	rejected := []Rejection{}
	reject := func(a Adapter, why string) { rejected = append(rejected, Rejection{a.Name, a.Index, why}) }
	for _, a := range all {
		if !a.Up {
			reject(a, "interface is disconnected")
			continue
		}
		if a.Guid == "" {
			reject(a, "missing interface GUID")
			continue
		}
		if !a.IPv4 && !a.IPv6 {
			reject(a, "no usable IPv4/IPv6 address and default route")
			continue
		}
		carrier := []string{}
		if a.Physical {
			carrier = append(carrier, a.Name)
		} else if a.ManualCandidate && (a.AssociationReason == "stack-member-missing" || a.AssociationReason == "no-supported-lower-layer-proof" || a.AssociationReason == "no-physical-member") {
			// Trusted native provider classified a known non-tunnel host-vNIC.
			// This only permits explicit selection, NOT path validation or route installation.
		} else {
			if (!(a.External && a.ManagementOS) && !a.StackVerified) || len(a.Members) == 0 {
				reject(a, associationRejectionReason(a.AssociationReason))
				continue
			}
			valid := true
			for _, id := range a.Members {
				p, ok := byIndex[id]
				if !ok || !p.Physical || !p.Up || id == a.Index {
					valid = false
					break
				}
				carrier = append(carrier, p.Name)
			}
			if !valid {
				reject(a, "lower physical adapter missing, disconnected, or non-physical")
				continue
			}
		}
		result = append(result, Candidate{
			Name:    a.Name,
			Index:   a.Index,
			Guid:    a.Guid,
			IPv4:    a.IPv4,
			IPv6:    a.IPv6,
			Carrier: carrier,
			Manual:  a.ManualCandidate,
			Reason:  a.AssociationReason,
		})
	}
	return result, rejected, nil
}

func associationRejectionReason(reason string) string {
	switch reason {
	case "tunnel-or-loopback-interface":
		return "tunnel or loopback interface"
	case "unsupported-virtual-component":
		return "unsupported virtual adapter type"
	case "interface-stack-cycle":
		return "interface stack cycle detected"
	case "stack-member-down-or-tunnel":
		return "lower stack member is down or is a tunnel interface"
	case "duplicate-interface-index", "interface-guid-ambiguous", "stack-interface-guid-ambiguous", "duplicate-stack-member":
		return "duplicate or invalid interface identity or stack membership"
	default:
		return "no verified lower physical adapter association"
	}
}
