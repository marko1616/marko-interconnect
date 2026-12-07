> Historical 18e452f acceptance snapshot. For the subsequent physical-binding/capture implementation and current evidence boundaries, read [the egress runbook](windows-egress-runbook.md).

# Frozen-scope acceptance record

Continuation input: signed 3d07aea9cd277fba2808160697a52dc0bb38c1a9.
Cumulative patch base: 769a1a9beb41c5952791a7c764869465a6fc0295.
Parallel producer: signed 9b71ec2cf74a02613251736d35f69abae169282a;
fixtures-native-start-fix, not the earlier fixtures directory.

## Completed implementation and host evidence

1. Routed TLS DoH, hosts, managed shared UDP DNS, stable bounded FakeIP A/AAAA
   allocation and restoration. Numeric resolver endpoint, explicit bootstrap vs
   selected-node follow-route, ordered second pass, no application system-DNS
   fallback, private prefix and unknown/mapped fake-address rejection.
2. SOCKS UDP ASSOCIATE authenticated by the frontend gate; persistent per-node,
   per-destination core UDP sockets, source pinning and control-lifetime ownership.
   Raw IP UDP is wired through gVisor/Wintun's existing packet seam and authenticated
   frontend. No private packet reaches the proxy. No failed proxy becomes direct.
3. Existing ring child startup/stop/error ownership retained. **Production route
   activation and dual-stack WFP exceptions/recovery are not implemented.** Installer
   remains disabled rather than asserting safety from diagnostic or simulation.
4. One host integration function exercises TLS first acquisition, original-core
   startup, loopback-core application traffic, distinct HK/SG paths, group change,
   routed DNS, managed hosts/FakeIP, UDP, candidate failure/old-core survival and
   stop. It also invokes the actual supervisor's loopback listeners and stop path;
   native pipe/SCM adapters are not replaced with fake Windows implementations.

Rust serial suite: 26 unit tests, one contract compile-case driver, four v1
integration tests, all passed with opt-in environment supplied (31 test functions).
An earlier parallel run transiently failed a legacy fake-core inspection with
core_unavailable; no legacy source was changed, and serial repeat including real
core gates passed. Do not describe that first run as all green.
Go packet suite includes repeated UDP application payload round-trips with the same
association source, private-network non-dialing, core-unavailable direct traps and
existing TCP/lifecycle cases. Tests use synthetic IP packets, not a host interface.

The local TLS test changes only synthetic routing fixtures for deterministic
payload probes: policy DNS server IPs become 127.0.0.1, test-only trust/port injected,
node outbounds become separate loopback SOCKS listeners preserving node IDs,
one hosts entry and two domain rules inserted. Core DNS is not stripped or repaired
by the consumer. Raw original assembled dial is separately started unchanged.
DoH request/response bytes are transported through original sing-box 1.14.2 and
verified TLS, not a mocked resolver return value. No WAN subscription was fetched.

## Boundaries

- Windows AMD64 PE linkage is build evidence, not Windows execution acceptance.
- Not tested on Windows: SCM registration/status/recovery, actual pipe ACL and
  GUI operation, Wintun packet ring, BFE socket/kernel WG attribution, WG tunnel
  connectivity or preservation of an existing SSH flow.
- No system interception is enabled: route ownership is absent, and a safe
  independent dual-stack WFP policy cannot yet be generated from current identity
  evidence. No new allowlist, SYSTEM exemption or address-only escape was added.
- Full four-page GUI, HTTP absolute-form forwarding, real-IP TTL reverse mapping,
  process/sniffed identity and physical interface binding remain outside this
  completed explicit-proxy slice. The source usage document enumerates behavior.
- Successful changed-core cutover can disconnect old TCP/UDP. Failed candidates
  preserve the running core. Map capacity exhaustion rejects; restart invalidates
  volatile FakeIP mappings. Live QUIC/game NAT performance is not an acceptance claim.
- No routes, service registration, deployment, push or live WG changes occurred.

The final archive manifest pins the signed delivery commit, exact patch file list,
fresh-apply byte comparisons, source-linked PE hashes, toolchains and build results.
