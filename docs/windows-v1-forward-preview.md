> Current route-capture implementation and operating instructions: [Windows egress runbook](windows-egress-runbook.md). The capture/physical-binding limitations below describe the retained 18e452f milestone, not the current opt-in `--takeover` path. WFP/kill-switch prerequisites were withdrawn by the user; none are installed by the new path.

# Windows v1 forward client (explicit proxy usable; system takeover disabled)

This is not a complete system-wide VPN or a verified Windows firewall. It keeps
forward and private WireGuard services independent. No installer runs during
builds. The inherited legacy commands remain present but are not the v1 path.

## Entrypoints

`marko-interconnect-dispatcher-client.exe` provides:

- `v1-validate DEVICE PROFILE POLICY_JSON DIAL_JSON`: validate the projection pair.
- `v1-serve DEVICE PROFILE POLICY_JSON DIAL_JSON SING_BOX_EXE LISTEN_PORT`:
  foreground loopback mixed SOCKS5 / HTTP CONNECT; Ctrl+C stops this runtime.
  No frontend password in this development entry. Other local users can use it.
- `v1-forward-service DEVICE PROFILE POLICY_JSON DIAL_JSON SING_BOX_EXE LISTEN_PORT PASSWORD_FILE [OPERATOR_SID]`:
  SCM entry for **MarkoV1Forward** using local projections.
- `v1-forward-api-service BASE PROFILE EXPECTED_DEVICE TOKEN_FILE SING_BOX_EXE LISTEN_PORT PASSWORD_FILE [OPERATOR_SID]`:
  the same SCM service, first HTTPS directory/policy/dial acquisition and periodic
  refresh (60 seconds). BASE may end in /v1. Tokens are read from a file, not argv.
- `v1-wireguard-service WG_JSON SING_BOX_EXE`: **MarkoV1WireGuard**, an independent
  child and stop path. `configured:false` exits without creating an interface.

SCM registration, account provisioning and automatic-start configuration are not
performed here. These image-argument contracts are not install commands. Paths
must be absolute trusted local files; protect the executable, parent directories,
configuration, token and password files before use. A path existence check alone
is not permission verification. The ingress password is 48 lowercase hex bytes
(optional final newline); frontend username is `marko`. Never put it in argv.

`marko-selector-gui.exe` opens a native Windows group/member picker; it verifies
the named-pipe server PID against the forward SCM service before sending a
request. The restricted pipe exists only when OPERATOR_SID was supplied. GUI
shows nested groups and node display names, commits only validated memberships,
and reports failure rather than success. It cannot read credentials or control
WG. It is not the four-page Overview/Connections/Logs UI from the full design.

## Actual data path

- The same foreground/SCM runtime binds loopback TCP LISTEN_PORT (SOCKS5 CONNECT,
  UDP ASSOCIATE, authenticated HTTP CONNECT), and UDP LISTEN_PORT (managed DNS).
  Managed DNS is a shared local resolver, **not user-authenticated**. It is not
  automatically installed as Windows system DNS. LISTEN_PORT must be free for
  both TCP and UDP. Frontend credential checks cover SOCKS UDP association too.
- Each proxy decision uses the selected node's independently generated core
  credentials. The real sing-box instance routes auth_user to that exact outbound;
  failures never retry direct. A validated direct decision uses a numeric socket.
- hosts returns configured real addresses before FakeIP. Proxy A/AAAA DNS queries
  allocate a shared runtime-owned fake address; mappings survive profile/core
  replacement, are not reused, and cap at 65,536 entries. Unknown fake addresses
  are rejected. Stopping loses the map; old fake connections then fail closed.
- Domain connections resolve using real TLS DoH over the rule's bootstrap or
  follow-route transport. Bootstrap is explicitly direct to its numeric server;
  follow-route queries use the selected node or explicit direct route. There is
  no OS DNS fallback in this route resolver. TLS uses bundled public roots and
  verifies the numeric server certificate. Redirects are refused. TLS fixtures
  inject trust and a non-443 port only in host test builds.
- The first ordered rule pass either fixes an action, or queries via final and
  re-evaluates the same rules with a real IP. A matched domain rule is not replaced
  by a later IP rule. Private destination prefixes are refused by this forward
  path even when a domain rule selected a proxy. The independent WG service is
  not restarted or silently used to bypass that refusal.
- Non-A/AAAA managed questions (including HTTPS/SVCB) go to the selected DoH.
  SOCKS UDP packets and SOCKS TCP CONNECT to port 53 are intercepted internally;
  they do not send to the application-specified resolver. DNS over HTTP CONNECT
  is an ordinary CONNECT stream, not a hijack entry. Managed raw TCP DNS is not
  exposed. Host raw UDP DNS responses have a 4 KiB request limit.
- UDP associations remain owned by the authenticated TCP control connection.
  Connected sockets/core associations are isolated by selected node, resolved
  destination and original address. At most 32 flows per association, 60 seconds
  idle expiry, 300 seconds association idle expiry. Fragments are rejected. A
  changed selection creates another node-specific association, never reuses the
  previous node's credentials. Unsolicited replies are forwarded while live.
- Switching groups does not restart a core. Refresh with identical dial updates
  policy atomically and preserves still-valid selections; changed dial is checked,
  started and authenticated before cutover. Candidate failure retains old state.
  Successful core replacement can disconnect old TCP/UDP flows. API failure does
  not fall back to an unverified download. API source fetching retains its own
  HTTPS transport (and normal resolver for BASE); it is not the application DoH.

## Capture boundary: not an enabled kill switch

An explicit `[OPERATOR_SID --capture-helper ABSOLUTE_HELPER]` suffix may start
`marko-capture.exe`, owning a Wintun ring with external configuration. It installs
**no addresses, routes or WFP rules**. No safe route activation is currently wired.
Refresh is disabled in this experimental capture mode. Its gVisor packet port now
forwards TCP and UDP via authenticated mixed ingress; private prefixes are dropped
before opening the proxy. EOF/stop and setup failures close its owned resources.
The helper requires the trusted Wintun runtime; not bundled or installed here.

**Unimplemented, not merely untested:** native route ownership/recovery and a
production dual-stack WFP policy with correct forward/WG/physical-interface
exceptions. The existing WFP helper refuses installation. Do not bypass that gate
or use `strict_route`, the diagnostic, a single-prefix model, SYSTEM or a broad
endpoint allowlist as evidence of fail-closed behavior. Same-image processes and
kernel WG socket attribution are not safely distinguished by current wiring.
No historical route is removed. The ring alone cannot offer system protection.

## Verification and remaining limits

Host Rust regression consumes the producer's original directory/policy/dial/WG
responses and starts the unmodified assembled new dial in real sing-box 1.14.2.
The end-to-end loopback test fetches over local TLS, starts a real core, sends
application payload, switches HK/SG upstream listeners, exercises routed DoH,
hosts, IPv4/IPv6 FakeIP, UDP, refresh failure/old-core survival, and stop.
For payload testing only, node outbounds are replaced by distinct loopback SOCKS
peers, policy DoH addresses become loopback and test-only TLS/port is injected;
original core DNS/outbound-direct fields are not stripped. Two synthetic domain
rules and one hosts entry provide deterministic probes. This is not a live
publisher-node connectivity claim or a Windows SCM end-to-end test.

Go tests inject synthetic IP packets through the actual gVisor port and exchange
TCP/UDP payloads with loopback SOCKS peers, including repeated UDP packets, private
prefix rejection and unavailable-proxy traps. No host interface/routes are changed.

Still missing from the wider design: full GUI/profile/setup UX, HTTP absolute-form
proxy requests, real-IP TTL reverse-map/sniffing/process attribution, speed tests,
physical-interface pinning and automatic DNS/system takeover. FakeIP is volatile;
DoH follows the first returned address (no Happy Eyeballs). DNSSEC/EDNS features are
not synthesized for local hosts/FakeIP answers. UDP/QUIC is forwarded, but game NAT
and live QUIC interoperability have not been validated. Default loopback listeners
are not an isolation boundary against mutually hostile local users.

Windows AMD64 linking is distinct from native execution. Windows SCM/pipe ACLs,
GUI operation, Wintun ring execution, BFE attribution, WG handshake and ongoing WG
SSH during forward restart remain untested. No deployment, push or network change
was made. WG independence is code/process ownership, not a proven SSH-continuity
or OS-level leak guarantee.
