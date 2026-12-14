// Package wgengine owns the platform-independent half of the WireGuard runtime:
// it validates the interface spec handed over by the Rust broker, turns it into
// wireguard-go UAPI operations, and decides when an endpoint or route must be
// re-applied. Everything that touches Wintun, iphlpapi or sockets sits behind
// the Device and Lookup seams so the decisions are testable on any OS.
package wgengine

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Key is a Curve25519 key. It never serialises itself back out, so a spec can
// be logged with %v without leaking the private key.
type Key [32]byte

func (k *Key) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return errors.New("key must be a base64 string")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return errors.New("key must be 32 bytes of standard base64")
	}
	copy(k[:], b)
	return nil
}

func (k Key) MarshalJSON() ([]byte, error) { return nil, errors.New("keys are never serialised") }
func (k Key) String() string               { return "(redacted)" }
func (k Key) GoString() string             { return "(redacted)" }
func (k Key) hex() string                  { return hex.EncodeToString(k[:]) }
func (k Key) isZero() bool                 { var z Key; return subtle.ConstantTimeCompare(k[:], z[:]) == 1 }

// Short is a non-secret display form for public keys.
func (k Key) Short() string { return base64.StdEncoding.EncodeToString(k[:])[:8] }

type Interface struct {
	Name       string         `json:"name"`
	Addresses  []netip.Prefix `json:"addresses"`
	MTU        int            `json:"mtu"`
	PrivateKey Key            `json:"private_key"`
}

type Peer struct {
	PublicKey    Key            `json:"public_key"`
	PresharedKey *Key           `json:"preshared_key,omitempty"`
	Host         string         `json:"host"`
	Port         uint16         `json:"port"`
	AllowedIPs   []netip.Prefix `json:"allowed_ips"`
	Keepalive    uint16         `json:"keepalive"`
}

// Strategy mirrors sing-box domain_resolver.strategy.
type Strategy string

const (
	StrategyAny        Strategy = ""
	StrategyIPv4Only   Strategy = "ipv4_only"
	StrategyIPv6Only   Strategy = "ipv6_only"
	StrategyPreferIPv4 Strategy = "prefer_ipv4"
	StrategyPreferIPv6 Strategy = "prefer_ipv6"
)

// Resolver is the bootstrap DoH endpoint used for peer host names.
type Resolver struct {
	Server   netip.Addr `json:"server"`
	Path     string     `json:"path"`
	Strategy Strategy   `json:"strategy"`
}

type Spec struct {
	Interface Interface `json:"interface"`
	Peers     []Peer    `json:"peers"`
	Resolver  Resolver  `json:"resolver"`
}

// Uplink is the physical interface outer WireGuard UDP must leave through.
type Uplink struct {
	Index uint32 `json:"index"`
	IPv4  bool   `json:"ipv4"`
	IPv6  bool   `json:"ipv6"`
}

const DefaultMTU = 1420

func (u Uplink) Validate() error {
	if u.Index == 0 || !(u.IPv4 || u.IPv6) {
		return errors.New("uplink needs an interface index and at least one address family")
	}
	return nil
}

// Validate normalises the spec in place (masked prefixes, default MTU) and
// rejects anything wireguard-go or the adapter would only half-apply.
func (s *Spec) Validate() error {
	n := s.Interface.Name
	if len(n) < 3 || len(n) > 6 || !strings.HasPrefix(n, "wg") || strings.Trim(n[2:], "0123456789") != "" {
		return fmt.Errorf("interface name %q must be wg<digits>", n)
	}
	if len(s.Interface.Addresses) == 0 {
		return errors.New("interface needs at least one address")
	}
	for _, a := range s.Interface.Addresses {
		if !a.IsValid() {
			return errors.New("invalid interface address")
		}
	}
	if s.Interface.MTU == 0 {
		s.Interface.MTU = DefaultMTU
	}
	if s.Interface.MTU < 576 || s.Interface.MTU > 65535 {
		return fmt.Errorf("MTU %d out of range", s.Interface.MTU)
	}
	if s.Interface.PrivateKey.isZero() {
		return errors.New("missing private key")
	}
	seen := map[Key]bool{}
	for i := range s.Peers {
		p := &s.Peers[i]
		if p.PublicKey.isZero() || seen[p.PublicKey] {
			return fmt.Errorf("peer %d: missing or duplicate public key", i)
		}
		seen[p.PublicKey] = true
		if p.Host == "" || len(p.Host) > 253 || strings.ContainsAny(p.Host, " /\\:@") && !isIP(p.Host) {
			return fmt.Errorf("peer %d: invalid host", i)
		}
		if p.Port == 0 {
			return fmt.Errorf("peer %d: missing port", i)
		}
		if len(p.AllowedIPs) == 0 {
			return fmt.Errorf("peer %d: no allowed IPs", i)
		}
		for j, a := range p.AllowedIPs {
			if !a.IsValid() {
				return fmt.Errorf("peer %d: invalid allowed IP", i)
			}
			p.AllowedIPs[j] = a.Masked()
		}
	}
	switch s.Resolver.Strategy {
	case StrategyAny, StrategyIPv4Only, StrategyIPv6Only, StrategyPreferIPv4, StrategyPreferIPv6:
	default:
		return fmt.Errorf("unknown resolver strategy %q", s.Resolver.Strategy)
	}
	if s.needsResolver() {
		if !s.Resolver.Server.IsValid() {
			return errors.New("peer host names need a bootstrap DoH server")
		}
		if s.Resolver.Path == "" {
			s.Resolver.Path = "/dns-query"
		}
		if !strings.HasPrefix(s.Resolver.Path, "/") || strings.ContainsAny(s.Resolver.Path, "?# ") {
			return errors.New("invalid DoH path")
		}
	}
	return nil
}

func (s *Spec) needsResolver() bool {
	for _, p := range s.Peers {
		if !isIP(p.Host) {
			return true
		}
	}
	return false
}

// Routes is the deduplicated set of allowed IPs, the prefixes wg0 must route.
func (s *Spec) Routes() []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range s.Peers {
		for _, a := range p.AllowedIPs {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func isIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// Diff returns entries only in a, and entries only in b.
func Diff[T comparable](a, b []T) (onlyA, onlyB []T) {
	inB := map[T]bool{}
	for _, x := range b {
		inB[x] = true
	}
	inA := map[T]bool{}
	for _, x := range a {
		inA[x] = true
		if !inB[x] {
			onlyA = append(onlyA, x)
		}
	}
	for _, x := range b {
		if !inA[x] {
			onlyB = append(onlyB, x)
		}
	}
	return
}
