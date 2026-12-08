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
	Name    string   `json:"name"`
	Index   uint32   `json:"index"`
	Guid    string   `json:"guid"`
	IPv4    bool     `json:"ipv4"`
	IPv6    bool     `json:"ipv6"`
	Carrier []string `json:"carrier"`
	Manual  bool     `json:"manual"`
	Reason  string   `json:"association_reason"`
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
			reject(a, "介面未連線")
			continue
		}
		if a.Guid == "" {
			reject(a, "缺少介面 GUID")
			continue
		}
		if !a.IPv4 && !a.IPv6 {
			reject(a, "沒有同時具備可用位址與預設路由的地址族")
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
				reject(a, "未證實原生介面堆疊或 External switch → ManagementOS → 實體成員關係；不是按名稱／MAC 判定")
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
				reject(a, "實體成員不存在、未連線或其實是虛擬介面")
				continue
			}
		}
		result = append(result, Candidate{a.Name, a.Index, a.Guid, a.IPv4, a.IPv6, carrier, a.ManualCandidate, a.AssociationReason})
	}
	return result, rejected, nil
}
