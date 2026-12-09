package topology

import (
	"net/netip"
	"sort"
	"strings"
)

// AdapterEvidence holds raw per-interface facts collected from Windows IP Helper APIs.
type AdapterEvidence struct {
	Name          string
	Index         uint32
	Guid          string
	Component     string
	InterfaceType uint32
	Physical      bool
	Up            bool
	IPv4          bool
	IPv6          bool
	Lower         []uint32
}

// Association is the verified physical-carrier proof for a single adapter.
type Association struct {
	Reason   string
	Members  []uint32
	Verified bool
}

// AssociationEvidence records a non-physical adapter's association summary for diagnostics.
type AssociationEvidence struct {
	Reason          string   `json:"reason"`
	HostIndices     []uint32 `json:"host_indices"`
	PhysicalIndices []uint32 `json:"physical_indices"`
}

const (
	// Standard Windows IANA interface types excluded from uplink candidates.
	ifTypeLoopback    = 24
	ifTypePropVirtual = 53
	ifTypeTunnel      = 131
)

func supportedVirtualComponent(component string) bool {
	return strings.EqualFold(component, "vms_mp") || strings.EqualFold(component, "ms_bridge")
}

func nonTunnel(a AdapterEvidence) bool {
	return a.InterfaceType != ifTypeTunnel &&
		a.InterfaceType != ifTypeLoopback &&
		a.InterfaceType != ifTypePropVirtual
}

// ValidGuid checks that raw is a canonical non-zero GUID (with or without braces).
func ValidGuid(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	parts := strings.Split(trimmed, "-")
	if len(parts) != 5 {
		return false
	}
	lengths := [5]int{8, 4, 4, 4, 12}
	anyNonZero := false
	for i, part := range parts {
		if len(part) != lengths[i] {
			return false
		}
		for j := 0; j < len(part); j++ {
			c := part[j]
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return false
			}
			if c != '0' {
				anyNonZero = true
			}
		}
	}
	return anyNonZero
}

func guidCount(all []AdapterEvidence, guid string) int {
	n := 0
	for _, x := range all {
		if strings.EqualFold(x.Guid, guid) {
			n++
		}
	}
	return n
}

// Associate verifies an adapter's physical carrier membership from the OS interface stack.
func Associate(selected AdapterEvidence, all []AdapterEvidence) Association {
	by := make(map[uint32]AdapterEvidence, len(all))
	for _, a := range all {
		if a.Index == 0 {
			return Association{Reason: "duplicate-interface-index"}
		}
		if _, dup := by[a.Index]; dup {
			return Association{Reason: "duplicate-interface-index"}
		}
		by[a.Index] = a
	}
	if !ValidGuid(selected.Guid) || guidCount(all, selected.Guid) != 1 {
		return Association{Reason: "interface-guid-ambiguous"}
	}
	if !nonTunnel(selected) {
		return Association{Reason: "tunnel-or-loopback-interface"}
	}
	if selected.Physical {
		return Association{Verified: true, Reason: "hardware-interface", Members: []uint32{}}
	}
	if !supportedVirtualComponent(selected.Component) {
		return Association{Reason: "unsupported-virtual-component"}
	}

	visiting := map[uint32]bool{}
	leaves := map[uint32]bool{}
	var reason string
	var walk func(id uint32) bool
	walk = func(id uint32) bool {
		a, ok := by[id]
		if !ok {
			reason = "stack-member-missing"
			return false
		}
		if !ValidGuid(a.Guid) || guidCount(all, a.Guid) != 1 {
			reason = "stack-interface-guid-ambiguous"
			return false
		}
		if !nonTunnel(a) || !a.Up {
			reason = "stack-member-down-or-tunnel"
			return false
		}
		if visiting[id] {
			reason = "interface-stack-cycle"
			return false
		}
		visiting[id] = true
		if a.Physical {
			leaves[id] = true
			delete(visiting, id)
			return true
		}
		if !supportedVirtualComponent(a.Component) || len(a.Lower) == 0 {
			reason = "no-supported-lower-layer-proof"
			return false
		}
		seenChild := make(map[uint32]bool, len(a.Lower))
		for _, child := range a.Lower {
			if seenChild[child] {
				reason = "duplicate-stack-member"
				return false
			}
			seenChild[child] = true
		}
		for _, child := range a.Lower {
			if !walk(child) {
				return false
			}
		}
		delete(visiting, id)
		return true
	}

	good := walk(selected.Index) && len(leaves) > 0
	if !good {
		if reason == "" {
			reason = "no-physical-member"
		}
		return Association{Verified: false, Reason: reason, Members: []uint32{}}
	}
	members := make([]uint32, 0, len(leaves))
	for id := range leaves {
		members = append(members, id)
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	return Association{
		Verified: true,
		Reason:   "verified-native-interface-stack",
		Members:  members,
	}
}

// ManualCandidate allows explicit user selection of a known host-vNIC when stack
// proof is incomplete, while still rejecting tunnels, cycles, or down members.
func ManualCandidate(a AdapterEvidence, all []AdapterEvidence) bool {
	if !a.Up || !(a.IPv4 || a.IPv6) || !supportedVirtualComponent(a.Component) || !nonTunnel(a) {
		return false
	}
	proof := Associate(a, all)
	if proof.Verified {
		return false
	}
	switch proof.Reason {
	case "stack-member-missing", "no-supported-lower-layer-proof", "no-physical-member":
	default:
		return false
	}
	by := make(map[uint32]AdapterEvidence, len(all))
	for _, x := range all {
		by[x.Index] = x
	}
	visiting := map[uint32]bool{}
	var safe func(id uint32) bool
	safe = func(id uint32) bool {
		x, ok := by[id]
		if !ok {
			return true
		}
		if visiting[id] {
			return false
		}
		visiting[id] = true
		if !x.Up || !nonTunnel(x) || (!x.Physical && !supportedVirtualComponent(x.Component)) {
			return false
		}
		for _, child := range x.Lower {
			if !safe(child) {
				return false
			}
		}
		delete(visiting, id)
		return true
	}
	return safe(a.Index)
}

// ValidUsableAddress matches Windows Preferred unicast address eligibility (DAD state 4).
func ValidUsableAddress(ip netip.Addr, isIPv6 bool, dadState uint32) bool {
	if dadState != 4 || !ip.IsValid() || ip.IsLoopback() {
		return false
	}
	if isIPv6 {
		if !ip.Is6() {
			return false
		}
		return !ip.IsLinkLocalUnicast() && !ip.IsMulticast() && !ip.IsUnspecified()
	}
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] != 0 && b[0] < 224 && !(b[0] == 169 && b[1] == 254)
}

// IsDefaultRoute returns true when prefix is 0.0.0.0/0 or ::/0 with a non-unspecified NextHop.
func IsDefaultRoute(prefix netip.Prefix, nextHop netip.Addr, isIPv6 bool) bool {
	if !prefix.IsValid() || prefix.Bits() != 0 || !prefix.Addr().IsUnspecified() {
		return false
	}
	if isIPv6 != prefix.Addr().Is6() {
		return false
	}
	return nextHop.IsValid() && (nextHop.Is6() == isIPv6) && !nextHop.IsUnspecified()
}

// IsStaleAdapter identifies leftover capture TUN adapters created by this client.
func IsStaleAdapter(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "interconn-") ||
		strings.HasPrefix(lower, "marko-") ||
		name == "MarkoV1ForwardTun"
}

// IsCollisionAddress checks whether an interface IP collides with our reserved TUN prefixes.
func IsCollisionAddress(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	s := strings.ToLower(ip.String())
	return strings.HasPrefix(s, "172.31.255.") || strings.HasPrefix(s, "fd7a:6d61:726b:ffff:")
}

// BuildAdapters converts raw OS interface evidence into topology.Adapter entries and probe associations.
func BuildAdapters(model []AdapterEvidence) ([]Adapter, []AssociationEvidence, int) {
	rows := make([]Adapter, 0, len(model))
	associations := make([]AssociationEvidence, 0)
	managementAdapters := 0
	for _, a := range model {
		if strings.EqualFold(a.Component, "vms_mp") {
			managementAdapters++
		}
		proof := Associate(a, model)
		linked := proof.Verified && !a.Physical
		members := proof.Members
		if members == nil {
			members = []uint32{}
		}
		rows = append(rows, Adapter{
			Name:              a.Name,
			Index:             a.Index,
			Guid:              a.Guid,
			Up:                a.Up,
			Physical:          a.Physical && proof.Verified,
			IPv4:              a.IPv4,
			IPv6:              a.IPv6,
			External:          false,
			ManagementOS:      false,
			StackVerified:     linked,
			ManualCandidate:   ManualCandidate(a, model),
			AssociationReason: proof.Reason,
			Members:           members,
		})
		if !a.Physical {
			associations = append(associations, AssociationEvidence{
				Reason:          proof.Reason,
				HostIndices:     []uint32{a.Index},
				PhysicalIndices: members,
			})
		}
	}
	return rows, associations, managementAdapters
}
