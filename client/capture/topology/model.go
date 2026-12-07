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
	External     bool     `json:"external"`
	ManagementOS bool     `json:"management_os"`
	Members      []uint32 `json:"members"`
}
type Candidate struct {
	Name    string   `json:"name"`
	Index   uint32   `json:"index"`
	Guid    string   `json:"guid"`
	IPv4    bool     `json:"ipv4"`
	IPv6    bool     `json:"ipv6"`
	Carrier []string `json:"carrier"`
}

func Candidates(all []Adapter) ([]Candidate, error) {
	seen := map[uint32]bool{}
	byIndex := map[uint32]Adapter{}
	for _, a := range all {
		if a.Index == 0 || seen[a.Index] {
			return nil, fmt.Errorf("ambiguous interface identity")
		}
		seen[a.Index] = true
		byIndex[a.Index] = a
	}
	result := []Candidate{}
	for _, a := range all {
		if !a.Up || a.Guid == "" || (!a.IPv4 && !a.IPv6) {
			continue
		}
		carrier := []string{}
		if a.Physical {
			carrier = append(carrier, a.Name)
		} else {
			if !a.External || !a.ManagementOS || len(a.Members) == 0 {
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
				continue
			}
		}
		result = append(result, Candidate{a.Name, a.Index, a.Guid, a.IPv4, a.IPv6, carrier})
	}
	return result, nil
}
