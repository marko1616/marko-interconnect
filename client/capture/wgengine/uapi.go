package wgengine

import (
	"bufio"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Endpoints is the last resolved endpoint per peer. A peer without an entry
// has an unresolved host: it is configured but cannot initiate yet.
type Endpoints map[Key]netip.AddrPort

func writePeer(b *strings.Builder, p Peer, ep netip.AddrPort, withEndpoint bool) {
	fmt.Fprintf(b, "public_key=%s\n", p.PublicKey.hex())
	if p.PresharedKey != nil {
		fmt.Fprintf(b, "preshared_key=%s\n", p.PresharedKey.hex())
	} else {
		b.WriteString("preshared_key=" + strings.Repeat("0", 64) + "\n")
	}
	if withEndpoint && ep.IsValid() {
		fmt.Fprintf(b, "endpoint=%s\n", ep)
	}
	fmt.Fprintf(b, "persistent_keepalive_interval=%d\n", p.Keepalive)
	b.WriteString("replace_allowed_ips=true\n")
	for _, a := range p.AllowedIPs {
		fmt.Fprintf(b, "allowed_ip=%s\n", a)
	}
}

// FullConfig is the initial UAPI set operation for a fresh device.
func FullConfig(s Spec, eps Endpoints) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", s.Interface.PrivateKey.hex())
	b.WriteString("replace_peers=true\n")
	for _, p := range s.Peers {
		writePeer(&b, p, eps[p.PublicKey], true)
	}
	return b.String()
}

func samePeer(a, b Peer) bool {
	if a.Keepalive != b.Keepalive || (a.PresharedKey == nil) != (b.PresharedKey == nil) {
		return false
	}
	if a.PresharedKey != nil && *a.PresharedKey != *b.PresharedKey {
		return false
	}
	x, y := Diff(a.AllowedIPs, b.AllowedIPs)
	return len(x) == 0 && len(y) == 0
}

// Delta is the minimal in-place UAPI operation turning (old, oldEps) into
// (next, nextEps). Unchanged peers are not touched, so their sessions and any
// roamed endpoint survive; an endpoint is only written when its resolved value
// actually changed. Returns "" when nothing needs to change.
func Delta(old, next Spec, oldEps, nextEps Endpoints) string {
	var b strings.Builder
	if old.Interface.PrivateKey != next.Interface.PrivateKey {
		fmt.Fprintf(&b, "private_key=%s\n", next.Interface.PrivateKey.hex())
	}
	previous := map[Key]Peer{}
	for _, p := range old.Peers {
		previous[p.PublicKey] = p
	}
	current := map[Key]bool{}
	for _, p := range next.Peers {
		current[p.PublicKey] = true
		was, existed := previous[p.PublicKey]
		ep, oldEp := nextEps[p.PublicKey], oldEps[p.PublicKey]
		endpointChanged := ep.IsValid() && ep != oldEp
		switch {
		case !existed:
			writePeer(&b, p, ep, true)
		case !samePeer(was, p):
			writePeer(&b, p, ep, endpointChanged)
		case endpointChanged:
			fmt.Fprintf(&b, "public_key=%s\nupdate_only=true\nendpoint=%s\n", p.PublicKey.hex(), ep)
		}
	}
	for _, p := range old.Peers {
		if !current[p.PublicKey] {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", p.PublicKey.hex())
		}
	}
	return b.String()
}

// PeerStatus is the non-secret runtime view of one peer.
type PeerStatus struct {
	PublicKey     string `json:"public_key"`
	Endpoint      string `json:"endpoint,omitempty"`
	LastHandshake int64  `json:"last_handshake_unix"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
}

// ParseStatus reads an IpcGet dump. Secret lines (keys) are skipped, never copied.
func ParseStatus(dump string, peers []Peer) []PeerStatus {
	byHex := map[string]Key{}
	for _, p := range peers {
		byHex[p.PublicKey.hex()] = p.PublicKey
	}
	var out []PeerStatus
	var cur *PeerStatus
	scanner := bufio.NewScanner(strings.NewReader(dump))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			short := value[:min(8, len(value))]
			if k, ok := byHex[value]; ok {
				short = k.Short()
			}
			out = append(out, PeerStatus{PublicKey: short})
			cur = &out[len(out)-1]
		case "endpoint":
			if cur != nil {
				cur.Endpoint = value
			}
		case "last_handshake_time_sec":
			if cur != nil {
				cur.LastHandshake, _ = strconv.ParseInt(value, 10, 64)
			}
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(value, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(value, 10, 64)
			}
		}
	}
	return out
}
