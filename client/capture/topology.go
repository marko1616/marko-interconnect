//go:build with_gvisor

package capture

import (
	"errors"
	"go4.org/netipx"
	"net/netip"
)

// RoutePrefixes is topology, not an authorization or kill-switch policy.
// Private/WG, loopback, link-local and multicast destinations retain OS routing.
func RoutePrefixes(private []netip.Prefix, v4, v6 bool) ([]netip.Prefix, error) {
	if !v4 && !v6 {
		return nil, errors.New("no confirmed uplink family")
	}
	var b netipx.IPSetBuilder
	if v4 {
		b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	}
	if v6 {
		b.AddPrefix(netip.MustParsePrefix("::/0"))
	}
	for _, s := range []string{"127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fe80::/10", "ff00::/8"} {
		b.RemovePrefix(netip.MustParsePrefix(s))
	}
	for _, p := range private {
		if p.Overlaps(netip.MustParsePrefix("172.31.255.0/30")) || p.Overlaps(netip.MustParsePrefix("fd7a:6d61:726b:ffff::/126")) {
			return nil, errors.New("private network overlaps capture addresses")
		}
		if !p.IsValid() || p != p.Masked() || p.Bits() == 0 {
			return nil, errors.New("invalid private exclusion")
		}
		b.RemovePrefix(p)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}

// CompleteOwned is shared by native activation and fault-injection tests.
// Installation failure destroys only the fresh adapter owned by this call.
func CompleteOwned[T interface{ Close() error }](owned T, install func() error) (T, error) {
	if err := install(); err != nil {
		return owned, errors.Join(err, owned.Close())
	}
	return owned, nil
}
