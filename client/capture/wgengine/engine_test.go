package wgengine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func specJSON(peerHost string, allowed ...string) string {
	if len(allowed) == 0 {
		allowed = []string{"10.77.0.0/24"}
	}
	al, _ := json.Marshal(allowed)
	return fmt.Sprintf(`{"interface":{"name":"wg0","addresses":["10.77.0.3/24"],"mtu":1280,"private_key":%q},
	"peers":[{"public_key":%q,"host":%q,"port":51820,"allowed_ips":%s,"keepalive":25}],
	"resolver":{"server":"223.5.5.5","path":"/dns-query","strategy":"ipv6_only"}}`, key(1), key(2), peerHost, al)
}

func mustSpec(t *testing.T, raw string) Spec {
	t.Helper()
	var s Spec
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSpecValidationAndRedaction(t *testing.T) {
	s := mustSpec(t, specJSON("gw.example"))
	if got := fmt.Sprintf("%v %+v %#v", s.Interface.PrivateKey, s, s); strings.Contains(got, key(1)) || strings.Contains(got, s.Interface.PrivateKey.hex()) {
		t.Fatalf("private key leaked: %s", got)
	}
	if _, err := json.Marshal(s); err == nil {
		t.Fatal("spec with keys must refuse to serialise")
	}
	for _, bad := range []string{
		strings.Replace(specJSON("gw.example"), `"wg0"`, `"eth0"`, 1),
		strings.Replace(specJSON("gw.example"), `"addresses":["10.77.0.3/24"]`, `"addresses":[]`, 1),
		strings.Replace(specJSON("gw.example"), `"port":51820`, `"port":0`, 1),
		strings.Replace(specJSON("gw.example"), `"ipv6_only"`, `"bogus"`, 1),
		specJSON("bad host"),
	} {
		var s Spec
		if json.Unmarshal([]byte(bad), &s) == nil && s.Validate() == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	var s2 Spec
	if err := json.Unmarshal([]byte(strings.Replace(specJSON("x"), key(1), "c2hvcnQ=", 1)), &s2); err == nil {
		t.Fatal("short key accepted")
	}
	lit := mustSpec(t, strings.Replace(specJSON("2001:db8::1"), `"server":"223.5.5.5",`, ``, 1))
	if lit.needsResolver() {
		t.Fatal("literal peers need no resolver")
	}
}

func TestDeltaTouchesOnlyWhatChanged(t *testing.T) {
	old := mustSpec(t, specJSON("gw.example"))
	ep := netip.MustParseAddrPort("[2001:db8::1]:51820")
	eps := Endpoints{old.Peers[0].PublicKey: ep}
	if d := Delta(old, old, eps, eps); d != "" {
		t.Fatalf("no-op produced %q", d)
	}
	moved := Endpoints{old.Peers[0].PublicKey: netip.MustParseAddrPort("[2001:db8::2]:51820")}
	if d := Delta(old, old, eps, moved); !strings.Contains(d, "update_only=true\nendpoint=[2001:db8::2]:51820") || strings.Contains(d, "private_key") || strings.Contains(d, "allowed_ip") {
		t.Fatalf("endpoint move: %q", d)
	}
	wider := mustSpec(t, specJSON("gw.example", "10.77.0.0/24", "10.88.0.0/16"))
	d := Delta(old, wider, eps, eps)
	if !strings.Contains(d, "replace_allowed_ips=true\nallowed_ip=10.77.0.0/24\nallowed_ip=10.88.0.0/16") || strings.Contains(d, "endpoint=") || strings.Contains(d, "remove=true") {
		t.Fatalf("allowed IP change: %q", d)
	}
	other := mustSpec(t, strings.Replace(specJSON("gw.example"), key(2), key(3), 1))
	d = Delta(old, other, eps, Endpoints{other.Peers[0].PublicKey: ep})
	if !strings.Contains(d, "remove=true") || !strings.Contains(d, "endpoint=[2001:db8::1]:51820") {
		t.Fatalf("peer swap: %q", d)
	}
	full := FullConfig(old, eps)
	if !strings.HasPrefix(full, "private_key="+old.Interface.PrivateKey.hex()+"\nreplace_peers=true\n") {
		t.Fatalf("full config: %q", full)
	}
}

func TestParseStatusSkipsSecrets(t *testing.T) {
	s := mustSpec(t, specJSON("gw.example"))
	dump := "private_key=" + s.Interface.PrivateKey.hex() + "\nlisten_port=5555\npublic_key=" + s.Peers[0].PublicKey.hex() +
		"\npreshared_key=" + strings.Repeat("ab", 32) + "\nendpoint=[2001:db8::1]:51820\nlast_handshake_time_sec=1700000000\nrx_bytes=10\ntx_bytes=20\n"
	got := ParseStatus(dump, s.Peers)
	if len(got) != 1 || got[0].RxBytes != 10 || got[0].TxBytes != 20 || got[0].LastHandshake != 1700000000 || got[0].PublicKey != s.Peers[0].PublicKey.Short() {
		t.Fatalf("%+v", got)
	}
	out, _ := json.Marshal(got)
	if bytes.Contains(out, []byte(s.Interface.PrivateKey.hex())) || bytes.Contains(out, []byte("abab")) {
		t.Fatal("secret copied into status")
	}
}

// dohServer answers A/AAAA for names in table over HTTPS.
func dohServer(t *testing.T, table map[string][]netip.Addr) (*httptest.Server, *sync.Map) {
	t.Helper()
	hits := &sync.Map{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var q dnsmessage.Message
		if r.Header.Get("Content-Type") != "application/dns-message" || q.Unpack(body) != nil {
			http.Error(w, "bad", 400)
			return
		}
		question := q.Questions[0]
		hits.Store(question.Name.String()+question.Type.String(), true)
		reply := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
		for _, a := range table[strings.TrimSuffix(question.Name.String(), ".")] {
			h := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
			switch {
			case a.Is4() && question.Type == dnsmessage.TypeA:
				h.Type = dnsmessage.TypeA
				reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
			case a.Is6() && question.Type == dnsmessage.TypeAAAA:
				h.Type = dnsmessage.TypeAAAA
				reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
			}
		}
		out, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func testDoH(srv *httptest.Server) *DoH {
	addr := netip.MustParseAddrPort(srv.Listener.Addr().String())
	client := srv.Client()
	client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	return &DoH{Server: addr.Addr(), Port: addr.Port(), Path: "/dns-query", Client: client}
}

func TestDoHLookupHonoursStrategyAndUplink(t *testing.T) {
	srv, hits := dohServer(t, map[string][]netip.Addr{
		"gw.example": {netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
	})
	d := testDoH(srv)
	dual := Uplink{Index: 7, IPv4: true, IPv6: true}
	ctx := context.Background()
	got, err := d.Lookup(StrategyIPv6Only, dual)(ctx, "gw.example")
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("ipv6_only: %v %v", got, err)
	}
	if _, seen := hits.Load("gw.example.A"); seen {
		t.Fatal("ipv6_only must not query A")
	}
	got, _ = d.Lookup(StrategyAny, Uplink{Index: 7, IPv6: true})(ctx, "gw.example")
	if len(got) != 1 || !got[0].Is6() {
		t.Fatalf("v6-only uplink: %v", got)
	}
	if _, err := d.Lookup(StrategyIPv4Only, Uplink{Index: 7, IPv6: true})(ctx, "gw.example"); err == nil {
		t.Fatal("ipv4_only over a v6-only uplink must fail")
	}
	if _, err := d.Lookup(StrategyAny, Uplink{Index: 7, IPv4: true})(ctx, "2001:db8::9"); err == nil {
		t.Fatal("v6 literal over v4-only uplink must fail")
	}
}

func TestParseAnswerRejectsMismatchesAndForeignRecords(t *testing.T) {
	name := dnsmessage.MustNewName("gw.example.")
	foreign := dnsmessage.MustNewName("evil.example.")
	alias := dnsmessage.MustNewName("edge.example.")
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: alias}},
			{Header: dnsmessage.ResourceHeader{Name: alias, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 5}}},
			{Header: dnsmessage.ResourceHeader{Name: foreign, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{6, 6, 6, 6}}},
		},
	}
	raw, _ := m.Pack()
	got, err := parseAnswer(raw, 7, name, dnsmessage.TypeA)
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.5") {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := parseAnswer(raw, 8, name, dnsmessage.TypeA); err == nil {
		t.Fatal("wrong ID accepted")
	}
}

type fakeDevice struct {
	ipc        []string
	addrs      map[netip.Prefix]bool
	routes     map[netip.Prefix]bool
	uplinks    []Uplink
	mtu        int
	closed     bool
	failIpcSet bool
	failLayout bool
	unbound    bool
}

func (f *fakeDevice) ConfigureNetwork(before, after Network) error {
	if f.failLayout {
		return errors.New("route install failure")
	}
	return ConfigureIndependent(f, before, after)
}
func (f *fakeDevice) IpcSet(s string) error {
	if len(f.uplinks) == 0 {
		f.unbound = true
	}
	if f.failIpcSet {
		return errors.New("ipc failure")
	}
	f.ipc = append(f.ipc, s)
	return nil
}
func (f *fakeDevice) IpcGet() (string, error) {
	return "public_key=" + strings.Repeat("02", 32) + "\nrx_bytes=1\n", nil
}
func (f *fakeDevice) BindUplink(u Uplink) error       { f.uplinks = append(f.uplinks, u); return nil }
func (f *fakeDevice) AddAddress(p netip.Prefix) error { f.addrs[p] = true; return nil }
func (f *fakeDevice) DeleteAddress(p netip.Prefix) error {
	delete(f.addrs, p)
	return nil
}
func (f *fakeDevice) AddRoute(p netip.Prefix) error    { f.routes[p] = true; return nil }
func (f *fakeDevice) DeleteRoute(p netip.Prefix) error { delete(f.routes, p); return nil }
func (f *fakeDevice) SetMTU(m int) error               { f.mtu = m; return nil }
func (f *fakeDevice) Identity() (uint64, uint32)       { return 0xabc, 42 }
func (f *fakeDevice) Close() error                     { f.closed = true; return nil }

type fakePlatform struct {
	opened  int
	dev     *fakeDevice
	answers map[string][]netip.Addr
	failDNS bool
}

func (p *fakePlatform) Open(name string, mtu int) (Device, error) {
	p.opened++
	p.dev = &fakeDevice{addrs: map[netip.Prefix]bool{}, routes: map[netip.Prefix]bool{}}
	return p.dev, nil
}
func (p *fakePlatform) Resolver(Resolver, Uplink) Lookup {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if p.failDNS {
			return nil, errors.New("dns down")
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			return []netip.Addr{ip}, nil
		}
		return p.answers[host], nil
	}
}

func TestEngineReconfiguresInPlaceAndReresolvesOnlyOnDNSMove(t *testing.T) {
	p := &fakePlatform{answers: map[string][]netip.Addr{"gw.example": {netip.MustParseAddr("2001:db8::1")}}}
	e := NewEngine(p, nil)
	ctx := context.Background()
	up := Uplink{Index: 7, IPv4: true, IPv6: true}
	r, err := e.Init(ctx, mustSpec(t, specJSON("gw.example")), up)
	if err != nil || !r.Changed || r.IfIndex != 42 || len(r.Pending) != 0 {
		t.Fatalf("init: %+v %v", r, err)
	}
	dev := p.dev
	if !dev.addrs[netip.MustParsePrefix("10.77.0.3/24")] || !dev.routes[netip.MustParsePrefix("10.77.0.0/24")] || dev.mtu != 1280 {
		t.Fatalf("init state: %+v", dev)
	}
	if !strings.Contains(dev.ipc[0], "endpoint=[2001:db8::1]:51820") {
		t.Fatalf("init ipc: %q", dev.ipc[0])
	}
	// Same spec, other uplink: rebind only, no peer churn, no new adapter.
	r, err = e.Reconfigure(ctx, mustSpec(t, specJSON("gw.example")), Uplink{Index: 9, IPv6: true})
	if err != nil || !r.Changed || p.opened != 1 || len(dev.ipc) != 1 || dev.uplinks[len(dev.uplinks)-1].Index != 9 {
		t.Fatalf("uplink switch: %+v %v ipc=%d opened=%d", r, err, len(dev.ipc), p.opened)
	}
	// Route added, address untouched.
	r, err = e.Reconfigure(ctx, mustSpec(t, specJSON("gw.example", "10.77.0.0/24", "10.88.0.0/16")), Uplink{Index: 9, IPv6: true})
	if err != nil || !dev.routes[netip.MustParsePrefix("10.88.0.0/16")] || !dev.addrs[netip.MustParsePrefix("10.77.0.3/24")] {
		t.Fatalf("route add: %+v %v", r, err)
	}
	if n, _ := e.Reresolve(ctx); n != 0 {
		t.Fatal("unchanged DNS must not rewrite endpoints")
	}
	p.answers["gw.example"] = []netip.Addr{netip.MustParseAddr("2001:db8::2")}
	before := len(dev.ipc)
	if n, err := e.Reresolve(ctx); n != 1 || err != nil || len(dev.ipc) != before+1 || !strings.Contains(dev.ipc[before], "update_only=true") {
		t.Fatalf("DNS move: n=%d err=%v ipc=%q", n, err, dev.ipc[before:])
	}
	// Transient DNS failure on reconfigure keeps the previous endpoint.
	p.failDNS = true
	r, err = e.Reconfigure(ctx, mustSpec(t, specJSON("gw.example", "10.77.0.0/24", "10.88.0.0/16")), Uplink{Index: 9, IPv6: true})
	if err != nil || r.Changed || len(r.Pending) != 1 {
		t.Fatalf("dns outage: %+v %v", r, err)
	}
	if _, err := e.Reconfigure(ctx, mustSpec(t, strings.Replace(specJSON("gw.example"), `"wg0"`, `"wg1"`, 1)), up); err == nil {
		t.Fatal("rename must require restart")
	}
	if err := e.Close(); err != nil || !dev.closed {
		t.Fatal("close must tear the adapter down")
	}
}

func TestEngineInitFailureClosesAdapterAndUnresolvedPeersStayPending(t *testing.T) {
	p := &fakePlatform{failDNS: true}
	e := NewEngine(p, nil)
	r, err := e.Init(context.Background(), mustSpec(t, specJSON("gw.example")), Uplink{Index: 7, IPv6: true})
	if err != nil || len(r.Pending) != 1 || strings.Contains(p.dev.ipc[0], "endpoint=") {
		t.Fatalf("pending init: %+v %v", r, err)
	}
	e.Close()
	p2 := &fakePlatform{answers: map[string][]netip.Addr{}}
	e2 := NewEngine(p2, nil)
	p2.dev = nil
	_, _ = e2.Init(context.Background(), mustSpec(t, specJSON("2001:db8::1")), Uplink{Index: 7, IPv6: true})
	e2.Close()
	p3 := &failingPlatform{}
	if _, err := NewEngine(p3, nil).Init(context.Background(), mustSpec(t, specJSON("2001:db8::1")), Uplink{Index: 7, IPv6: true}); err == nil || !p3.dev.closed {
		t.Fatal("failed init must close the half-built adapter")
	}
}

type failingPlatform struct{ dev *fakeDevice }

func (p *failingPlatform) Open(string, int) (Device, error) {
	p.dev = &fakeDevice{addrs: map[netip.Prefix]bool{}, routes: map[netip.Prefix]bool{}, failIpcSet: true}
	return p.dev, nil
}
func (p *failingPlatform) Resolver(Resolver, Uplink) Lookup {
	return func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
	}
}

func TestServeProtocolRoundTrip(t *testing.T) {
	p := &fakePlatform{answers: map[string][]netip.Addr{"gw.example": {netip.MustParseAddr("2001:db8::1")}}}
	in := strings.Join([]string{
		`{"op":"status"}`,
		`{"op":"init","spec":` + strings.ReplaceAll(specJSON("gw.example"), "\n", "") + `,"uplink":{"index":7,"ipv6":true}}`,
		`{"op":"status"}`,
		`not json`,
		`{"op":"close"}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := Serve(context.Background(), NewEngine(p, nil), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("%q", lines)
	}
	var replies []Reply
	for _, l := range lines {
		var r Reply
		json.Unmarshal([]byte(l), &r)
		replies = append(replies, r)
	}
	if replies[0].OK || !replies[1].OK || replies[1].Result.IfIndex != 42 || !replies[2].OK || replies[2].Status.Peers[0].RxBytes != 1 || replies[3].OK || !replies[4].OK {
		t.Fatalf("%s", out.String())
	}
	if strings.Contains(out.String(), key(1)) || !p.dev.closed {
		t.Fatal("secret echoed or adapter left open")
	}
}

var _ = tls.VersionTLS13
var _ net.Conn

func TestShutdownPreventsLateOpen(t *testing.T) {
	p := &fakePlatform{failDNS: true}
	e := NewEngine(p, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := e.Init(ctx, mustSpec(t, specJSON("gw.example")), Uplink{Index: 7, IPv6: true})
	if !errors.Is(err, context.Canceled) || p.opened != 0 {
		t.Fatalf("opened=%d err=%v", p.opened, err)
	}
}

func TestFailedNetworkChangeRestoresUplinkAndPeersOrRetiresDevice(t *testing.T) {
	p := new(fakePlatform)
	e := NewEngine(p, nil)
	before := mustSpec(t, specJSON("192.0.2.1"))
	after := mustSpec(t, specJSON("192.0.2.1", "10.78.0.0/24"))
	old := Uplink{Index: 7, IPv4: true}
	next := Uplink{Index: 9, IPv4: true}
	if _, err := e.Init(t.Context(), before, old); err != nil {
		t.Fatal(err)
	}
	if p.dev.unbound {
		t.Fatal("peers installed on unbound socket")
	}
	p.dev.failLayout = true
	if _, err := e.Reconfigure(t.Context(), after, next); err == nil || errors.Is(err, errStateLost) {
		t.Fatal("missing recoverable error", err)
	}
	d := p.dev
	if d.closed || len(d.ipc) != 3 || !strings.Contains(d.ipc[2], "10.77.0.0/24") || d.uplinks[len(d.uplinks)-1] != old {
		t.Fatal("did not restore previous peers/transport")
	}
	if status, err := e.Status(); err != nil || status.Uplink != 7 {
		t.Fatal("lost previous status", err)
	}
	d.failIpcSet = true
	r := handle(t.Context(), e, Request{Op: "reconfigure", Spec: &after, Uplink: next}, nil)
	if !r.Fatal || r.OK || !d.closed || e.dev != nil {
		t.Fatal("reported an uncertain device as usable")
	}
}

type companion struct {
	started, stopped int
	reject           bool
}

func (c *companion) Start(context.Context, json.RawMessage) error { c.started++; return nil }
func (c *companion) Stop() error                                  { c.stopped++; return nil }
func (c *companion) CheckOverlay(Network) error {
	if c.reject {
		return errors.New("private routes differ")
	}
	return nil
}

func TestSharedControlDetachesOneRoleAndChecksBeforePeerChange(t *testing.T) {
	p := new(fakePlatform)
	e := NewEngine(p, nil)
	c := new(companion)
	start := Request{Op: "capture-start"}
	if handle(t.Context(), e, start, nil).OK {
		t.Fatal("dedicated helper accepted capture")
	}
	call := func(r Request) Reply { return handle(t.Context(), e, r, c) }
	s := mustSpec(t, specJSON("192.0.2.1"))
	init := Request{Op: "init", Spec: &s, Uplink: Uplink{Index: 7, IPv4: true}}
	if !call(start).OK || !call(init).OK {
		t.Fatal("attach")
	}
	d := p.dev
	c.reject = true
	change := init
	change.Op = "reconfigure"
	change.Uplink.Index = 19
	if call(change).OK || len(d.uplinks) != 1 || len(d.ipc) != 1 {
		t.Fatal("modified device before validating routes")
	}
	if !call(Request{Op: "capture-stop"}).OK || c.stopped != 1 || d.closed {
		t.Fatal("lost WG")
	}
	if !call(start).OK || !call(Request{Op: "wg-stop"}).OK || c.stopped != 1 || !d.closed {
		t.Fatal("lost capture")
	}
	if call(init).OK || p.opened != 1 {
		t.Fatal("created device with invalid routes")
	}
	c.reject = false
	if !call(init).OK || p.opened != 2 || c.started != 2 {
		t.Fatal("reattach WG")
	}
	e.Close()
}

type failingDetach struct{ companion }

func (c *failingDetach) Stop() error { c.stopped++; return errors.New("detach failed") }

func TestSharedShutdownDrainsBothRolesEvenOnError(t *testing.T) {
	for _, line := range []string{"", "{\"op\":\"close\"}\n", "{\"op\":\"close\",\"spec\":42}\n"} {
		p := new(fakePlatform)
		e := NewEngine(p, nil)
		c := new(failingDetach)
		s := mustSpec(t, specJSON("192.0.2.1"))
		if !handle(t.Context(), e, Request{Op: "init", Spec: &s, Uplink: Uplink{Index: 7, IPv4: true}}, c).OK {
			t.Fatal("init")
		}
		var out bytes.Buffer
		err := ServeWithCapture(t.Context(), e, strings.NewReader(line), &out, c)
		if c.stopped != 1 || !p.dev.closed || (err == nil && !strings.Contains(out.String(), "detach failed")) {
			t.Fatalf("line %q: %d detaches, closed=%v, err=%v output=%s", line, c.stopped, p.dev.closed, err, out.String())
		}
	}
}
