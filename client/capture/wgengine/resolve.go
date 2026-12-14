package wgengine

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Lookup resolves a peer host to candidate addresses (already filtered by
// strategy and uplink families, best first).
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

// queryOrder is which record types to ask for, in preference order.
func queryOrder(strategy Strategy, up Uplink) []dnsmessage.Type {
	a, aaaa := dnsmessage.TypeA, dnsmessage.TypeAAAA
	var order []dnsmessage.Type
	switch strategy {
	case StrategyIPv4Only:
		order = []dnsmessage.Type{a}
	case StrategyIPv6Only:
		order = []dnsmessage.Type{aaaa}
	case StrategyPreferIPv6:
		order = []dnsmessage.Type{aaaa, a}
	default:
		order = []dnsmessage.Type{a, aaaa}
	}
	out := order[:0:0]
	for _, t := range order {
		if (t == a && up.IPv4) || (t == aaaa && up.IPv6) {
			out = append(out, t)
		}
	}
	return out
}

// DoH is an RFC 8484 client for one numeric bootstrap server. Its HTTP client
// must dial through the uplink (the caller injects a bound dialer).
type DoH struct {
	Server netip.Addr
	Path   string
	Client *http.Client
	Port   uint16 // 443 unless overridden (tests)
}

// NewDoH builds a client whose TCP connections are made by dial.
func NewDoH(r Resolver, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *DoH {
	transport := &http.Transport{
		DialContext:         dial,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		Proxy:               nil, // never an environment proxy
	}
	return &DoH{Server: r.Server, Path: r.Path, Client: &http.Client{Transport: transport, Timeout: 15 * time.Second}}
}

func (d *DoH) exchange(ctx context.Context, name string, kind dnsmessage.Type) ([]netip.Addr, error) {
	fqdn, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := uint16(idb[0])<<8 | uint16(idb[1])
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: fqdn, Type: kind, Class: dnsmessage.ClassINET}},
	}
	query, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	port := d.Port
	if port == 0 {
		port = 443
	}
	url := "https://" + net.JoinHostPort(d.Server.String(), strconv.Itoa(int(port))) + d.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	return parseAnswer(body, id, fqdn, kind)
}

// parseAnswer accepts only records on the question's CNAME chain.
func parseAnswer(body []byte, id uint16, q dnsmessage.Name, kind dnsmessage.Type) ([]netip.Addr, error) {
	var reply dnsmessage.Message
	if err := reply.Unpack(body); err != nil {
		return nil, err
	}
	if reply.ID != id || !reply.Response || len(reply.Questions) != 1 || reply.Questions[0].Type != kind {
		return nil, errors.New("DoH reply does not match the query")
	}
	if reply.RCode != dnsmessage.RCodeSuccess && reply.RCode != dnsmessage.RCodeNameError {
		return nil, fmt.Errorf("DoH rcode %v", reply.RCode)
	}
	chain := map[string]bool{lower(q.String()): true}
	for range 8 {
		grew := false
		for _, rr := range reply.Answers {
			if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && chain[lower(rr.Header.Name.String())] && !chain[lower(c.CNAME.String())] {
				chain[lower(c.CNAME.String())] = true
				grew = true
			}
		}
		if !grew {
			break
		}
	}
	var out []netip.Addr
	for _, rr := range reply.Answers {
		if !chain[lower(rr.Header.Name.String())] {
			continue
		}
		switch body := rr.Body.(type) {
		case *dnsmessage.AResource:
			if kind == dnsmessage.TypeA {
				out = append(out, netip.AddrFrom4(body.A))
			}
		case *dnsmessage.AAAAResource:
			if kind == dnsmessage.TypeAAAA {
				out = append(out, netip.AddrFrom16(body.AAAA))
			}
		}
	}
	return out, nil
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Lookup returns the strategy-ordered resolver for peer hosts. Literal
// addresses bypass DNS but still honour the uplink families.
func (d *DoH) Lookup(strategy Strategy, up Uplink) Lookup {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		if ip, err := netip.ParseAddr(host); err == nil {
			if (ip.Unmap().Is4() && !up.IPv4) || (ip.Is6() && !ip.Is4In6() && !up.IPv6) {
				return nil, fmt.Errorf("peer address %s needs an address family the uplink lacks", ip)
			}
			return []netip.Addr{ip.Unmap()}, nil
		}
		var errs []error
		for _, kind := range queryOrder(strategy, up) {
			addrs, err := d.exchange(ctx, host, kind)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if len(addrs) > 0 {
				return addrs, nil
			}
		}
		if len(errs) > 0 {
			return nil, errors.Join(errs...)
		}
		return nil, fmt.Errorf("no usable address for %s", host)
	}
}
