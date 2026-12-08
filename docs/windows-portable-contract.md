# Portable runtime contract and candidate verification

## Baseline / ownership
Source baseline: 73fabcef7caf9fe458375d6055e92f8fba810b7b, following 4dd86a0 fixture
and b9630713ee2e7bb9b1f9fb38aa9aca899179fe6d runtime (on hold after Defender report).
Latest workspace-local master pinned to 3904ad16b225045bd04510697291fb0900da8fb9.
No later Windows delivery observed in refs/worktrees. Existing selector-pipe Cargo.lock
and target are unrelated generated untracked files; do not package them.
Original cumulative patch base remains 769a1a9beb41c5952791a7c764869465a6fc0295.

## Production transitions / prerequisites
- GUI root is absolute Marko.exe parent. Manifest hash locks the compiled desktop before
  launching it; backend locks all six embedded-hash payload files during owned runtime.
- Ordinary window -> readonly preflight: native WMI inventory, graph trust, L3 usability,
  no credential request. Exactly one candidate is automatic, N candidates require choice.
- Disconnected -> API validated: existing Source requires HTTPS and device/profile contract.
- Config DTO -> verified Preferences via current candidate snapshot -> Binding via exact
  name/GUID and actual Winsock interface binding probe. Cached GUID is not proof.
- No runtime -> Owned thread/core: explicit temporary same-user elevation for WG/capture;
  proxy-only without WG can remain ordinary. No LocalSystem in the portable path.
- Owned forward stop consumes only its join handle. Owned WG has a separate handle/receipt.
  Forward stop does not stop WG. WG stop first stops forward. Each runtime Drop cleans its
  owned children; GUI parent ProcessWatch is a held process handle, not a reused PID check.
- Candidate installation validates before stop; startup failure restores old Installation
  and whichever owned runtimes were running. If restore fails, report separately, no success.
- Core refresh preserves the selected bind_interface even in proxy mode. Capture refresh
  remains disabled because private-prefix view cannot be atomically migrated yet.
- Session credential persistence is CurrentUser DPAPI plus a read-only MachineGuid check;
  portable preference JSON excludes credentials and interface identity. The GUI, not elevated
  broker, writes local encrypted storage. This is a machine-binding check, not hardware attestation.
- Shutdown restores owned capture resources; forced death of the broker/power loss has no
  automatic unowned route deletion. No kill switch or service-identity authorization added.

Opaque Binding is constructed by native evidence; parsed Installation is not a capability.
Owned's private thread/stop fields retain cleanup responsibility. Rust guarantees ownership
and closed request parsing, not Windows ACL truth, driver cleanup or runtime reachability.

## Documented topology source
MSFT_NetAdapter schema documents InterfaceGuid, HardwareInterface, ComponentID
(PnP hardware ID), and LowerLayerInterfaceIndices (indices immediately below this
interface in the interface stack):
https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/hh968170(v=vs.85)
Windows interface-stack table contract:
https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifstacktable

The implementation reads the documented CIM properties. It recognizes vms_mp/ms_bridge
components and requires their complete acyclic stack to live hardware; it does not invent
Msvm DeviceID-to-interface GUID mappings. Those component/graph expectations remain target
platform assumptions to observe; an absent graph is an explicit reason, not a made-up link.
The caller's 22/12/6 report contained same-MAC candidates, NOT the lower-layer stack; tests
add a SYNTHETIC graph 22 -> 12 -> 6. They prove usability and choice semantics, not that this
is the user's actual topology. Internal/unknown virtual NICs and tunnels are excluded.
No Hyper-V switch count was queried; its JSON field is null, not an invented zero observation.

## Source/build and security event
First-window runtime compilation removed. Marko.exe launches compiled Marko.Native.exe,
which uses .NET Framework 4.8 WinForms and System.Management. The build-only Roslyn compiler
ships with the existing PowerShell 7 host; reference assemblies are from the SHA-256-pinned
Microsoft.NETFramework.ReferenceAssemblies.net48 1.0.3 NuGet archive. Neither compiler,
references nor build.ps1 are included in the runtime ZIP. No Defender setting is changed.
The old error5/1116 correlation is evidence supplied by the supervisor, not a reproduced
root cause. A successful host build or absence of old startup script is NOT antivirus clearance.
Fixed scripts remain in explicit service installation and capture route mutation. Their
presence is disclosed; this candidate does not claim all Windows actions are compiled APIs.

## Verification scopes
`client/tests/desktop/native-models.ps1` runs exact compiled platform-neutral methods:
structural graph positives/negatives; 22-only availability; two valid choices; unrelated
virtual/tunnel exclusions; missing graph/cycle/down/member/GUID; bounded worker states;
absolute-root cwd/move isolation; safe preference URL; Unicode JSON serialization.
`portable-source.py` checks default branch and critical wiring only, not process behavior.
Existing Rust tests exercise readonly child exit/hang/held stdout, closed control, lifecycle
models, HTTP/TCP/UDP and binding logic. Actual loopback TLS/core tests remain separate from
released GUI E2E. Existing Go tests inject packets, test owned route cleanup order and topology.

NOT run here: Windows GUI, WMI/Hyper-V graph, Defender, UAC, DPAPI move across two machines,
portable process/pipe ownership, SCM coexistence, Wintun route/DNS cleanup or WG SSH continuity.
No RDP or image access. A candidate is for the supervisor, not an accepted end-user release.

## Isolated HTTPS review proposal (not provisioned)
The existing fixture docs/scripts use a fresh independent VM device/WG identity and deny
non-test destinations. Continue loopback self-signed TLS only in cfg(test) with explicit test
trust; that hook is not shipped. It does not prove formal ZIP login E2E.
For later private-VM E2E, supervisor may authorize a dedicated HTTPS hostname with a valid
certificate in production webpki roots, resolved privately to an isolated LAN terminator;
keep API upstream loopback and expose only test probes on the chosen test LAN interface.
This requires explicit DNS/certificate/listen authorization before provisioning. No public
listener, Windows trust-root edit, TLS bypass, formal backend or production identity is proposed
as an implicit action. Until approved, GUI-login E2E is pending a trusted isolated endpoint.


## Follow-up: reported missing-member host-vNIC
Baseline 8eefbdb7766c1796a328a523a87e3a608907f194, still same worktree and original
cumulative baseline. Existing generated selector-pipe files retained, no other edits imported.
The source fixture is client/tests/fixtures/windows-reported-8eefbdb-l3.json.

Structural association and manual eligibility are now separate production methods.
Only known host-vNIC components with live L3 and missing-graph evidence may be explicitly
selected. Visible bad graph members (tunnel/down/cycle/unknown virtual) still exclude it.
A sole manual candidate is NOT auto-selected. Go Candidates/Evaluate is shared by the GUI
--topology response, --probe runtime check, and openRing, so there is no old second strict
physical-member gate after the GUI accepts a manual choice.

The before_change path starts a temporary real bound core and performs certificate-verified
numeric bootstrap DoH with a random reserved DNS question. It does not modify routes or send
API credentials. The same check runs before capture and after capture but BEFORE foreground
accept handling/readiness; recursively captured outer traffic therefore cannot be reported
ready merely because a socket opened. A failed post-check drops this activation's Capture
owner. No existing adapter is opened/adopted. This is a runtime check, not a static proof of
Windows interface behavior or of every destination/address family.

The ordinary service configuration/install path uses the same probe (protected staging
includes verified core DLL dependencies); portable launch/install/configure and candidate
refresh do too. WG is not reconfigured by these probes. Existing wg0 conflicts still remain
explicit and are not adopted just because the L3 exit is now selectable.

Host verification includes 30 compiled C# production-method checks, the exact reported
manual-only shape plus negative tunnels/unknown-vNIC paths in Go, and shared production
checked_capture ordering (pre-fail: no activation; post-fail: drop only new owner; normal:
owner retained until stop). The real core/TLS probe test uses test-only loopback trust/port
and checks DNS payload, destination failure and dead core; production rejects that loopback
address as an egress proof. It does NOT measure a Windows interface or install host routes.

No Windows/VM/RDP run. Actual 22 physical path, IPv6 payload, post-Wintun routing and real
cleanup remain unmeasured here. Default portable state location remains unchanged; no
AppData/ProgramData fallback or persistent installation was introduced.


## Follow-up: Winsock2 IPv6 socket binding, per-family decisions, and factual GUI logs
Baseline 050b65f5a9088065a18f03fe058e898e117de229.

Root cause of reported `vEthernet (Bridge) (ifIndex 22) IPv6 socket 綁定失敗: An invalid argument was supplied.`:
`client/capture/cmd/marko-capture/ring_windows.go` created a raw Winsock2 `AF_INET6` socket
(whose Windows default is `IPV6_V6ONLY = 1`) and then called `setsockopt(s, IPPROTO_IP, IP_UNICAST_IF(31), ...)`
before `IPV6_UNICAST_IF`. Windows rejects `IPPROTO_IP` options on an IPv6-only `AF_INET6` socket
with `WSAEINVAL` (10022).

Fix:
- Extracted platform-neutral `topology.SocketBindPlan` and `topology.ApplySocketChecks` in
  `client/capture/topology/socket_bind.go`:
  - `AF_INET` uses only `IPPROTO_IP(0)` / `IP_UNICAST_IF(31)` with 4-byte network-byte-order `ifIndex`.
  - `AF_INET6` uses only `IPPROTO_IPV6(41)` / `IPV6_UNICAST_IF(31)` with 4-byte host-byte-order `ifIndex`
    and never sets `IPPROTO_IP` on an `AF_INET6` socket.
  - `index == 0` is rejected.
  - `ring_windows.go` verifies both UDP (`SOCK_DGRAM`) and TCP (`SOCK_STREAM`) sockets per family and
    passes exact 4-byte buffers via `windows.Setsockopt`.
- Per-address-family availability decisions:
  - IPv4 and IPv6 are confirmed independently. A failed family is disabled (never reported available)
    while a working sibling family remains usable and Wintun routes install only for confirmed families.
  - Added `UplinkFamilies` in `client/src/v1/egress/contract.rs` and `check_wg_families` in `egress.rs`:
    `path_probe` checks bootstrap DoH target IP family against confirmed uplink families before launching
    sing-box, and WireGuard startup checks `ipv4_only` / `ipv6_only` / literal peer IP families against
    confirmed uplink families.
  - Added `CREATE_NO_WINDOW` (`0x08000000`) to Windows child `Command::new` launches in `egress.rs`,
    `forward.rs`, `capture.rs`, and `service.rs`.
- Factual GUI logs:
  - Removed defensive boilerplate warnings from `Inventory.cs`, `topology/model.go`, `path_probe.rs`,
    and `MainForm.cs`. GUI detail logs now state what ran, per-family results, concrete impact, and next step.
- Verification boundary:
  - Verified on Linux host: Go unit tests (Winsock spec byte-order/level/option + per-family fallback),
    Rust unit/contract tests (`UplinkFamilies`, WG compatibility, path-probe family mismatch), C# production
    models, static wiring checks, Windows x64 cross-compilation of all binaries, and static ZIP/PE audit.
  - Unverified (no Windows/VM/RDP execution): live Windows Winsock2 `setsockopt` on real ifIndex 22,
    live IPv4/IPv6 DoH & WG/Forward payload on Windows, Wintun capture/restore on Windows, WinForms UI rendering.
