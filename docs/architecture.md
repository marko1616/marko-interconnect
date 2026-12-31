# Architecture & Engineering Contracts

## Module Layout

```text
start.sh / cli.py            Private CLI bootstrap and menu
scripts/                     Toolchain, docs, proof audit, package checks
management/                  Interactive menu, Docker runner, private settings, Windows release packaging
server/                      Python profile publisher (python -m server)
  contracts.py               Injectable ports and validation error types
  settings.py, configuration.py  v2 schema boundary, normalization, device binding
  sources.py, subscriptions.py   Subscription acquisition, per-source cache, clocks
  catalog.py                 Node deduplication, classification, rename rules, health probes
  compiler.py                Pure PolicyIR -> sing-box artifact compilation
  selector_graph.py          Acyclic selector expansion
  v1_projection.py, rule_assets.py  /v1/profiles projections and SRS rule decoding
  model.py, publication.py   Immutable byte-backed snapshots and atomic disk persistence
  explain.py, projection.py  Route explanation and bounded request projection
  publisher.py, http_api.py, runtime.py  Orchestration and HTTP handlers
  data/, schema/, templates/
  tests/                     unit/ and integration/ suites; shared fixtures/ exercise the production pipeline
client/                      Rust client workspace
  src/contracts/             Opaque types, typestate transitions, restrictive traits
  src/implementation/        Filesystem, network, and core process implementations
  src/v1/                    Windows portable runtime: forwarder, UDP relay, DNS, egress binding,
                             capture supervisor, refresh/cache, WireGuard supervisor, desktop broker
    flow.rs                  Per-flow planning: FakeIP restore, domain hints, policy decision
    forward/http.rs          HTTP/1 explicit proxy on policy-authorized sockets (including CONNECT)
    http1.rs                 Bounded HTTP/1.1 framing shared by DoH and uplink-bound refresh
    refresh.rs               TUN-safe refresh control, DPAPI profile cache, uplink-bound HTTPS transport
    network.rs               Per-broker typed leases for one portable Wintun helper
    wg.rs                    Native wireguard-go subprocess client and in-place reconfigure supervisor
    sniff/                   Pure HTTP Host / TLS SNI / QUIC Initial SNI parsers
    dns/                     FakeIP table, DoH transport, TTL response cache
  capture/                   Go shared Wintun packet switch (`shared/`), native wireguard-go engine (`wgengine/`), and process lookup
  interconn-iced-ui/         Native GPU-accelerated desktop GUI (iced + wgpu)
  windows-selector-pipe/     Windows named-pipe ACL and takeover guard crate
  tests/                     Rust contract and integration tests
tests/formal/                Python inputs, Rust observations and Lean contract checks
```

## Key Design Boundaries

### 1. Rust Type Contracts (`client/src/contracts/` vs `implementation/`)
- Contract files declare opaque domain types, state tags, and sealed traits only; concrete I/O and constructors live in separate implementation files.
- `BundleVerification` enforces the staged pipeline `Received -> ContractChecked -> CanonicalBundle -> Verified` with no public bypass or unchecked deserialization.
- `Revision` activation transitions (`Staged -> Pending -> Running -> Active`) consume prior states and borrow `LockedStore` + `CheckedCore`, preventing reuse or premature lock release.
- On the Windows v1 TUN ingress (`client/src/v1/forward.rs`), `ProcessName` is an opaque validated type constructed only on the authenticated loopback `IngressSource::Tun` bridge (never on the public `Mixed` proxy listener).

### 2. Windows Portable Runtime Isolation (`client/src/v1/`)

- **Shared adapter lifecycle** (portable): a vacant slot admits one process generation. A second role joins that generation. Detaching one of two roles keeps the owner; final detach serializes transport close and a bounded read-only release check. Two clean IP Helper / PnP observations return the slot to vacant. Timeouts, incomplete replies, a visible alias or requested GUID, or a present target devnode leave it pending. The next acquisition rechecks pending release before spawning. These checks do not authorize deletion. Recovery still requires independent evidence and re-verification.
- **Portable capture withdrawal**: a TUN-off-only Configure uses a one-shot channel scoped to the current Forward. It drains any in-flight capture retry, releases the capture lease, withdraws the dedicated ingress, clears the prefix pin and capture receipt, then acknowledges without stopping the mixed proxy. The WG lease, when present, remains independent. No API request is on this path. A change of listener, credentials, profile or uplink still follows normal validation and replacement.
- **Retired adapter, live proxy**: a detached identity stays terminal for network acquisition. Only a confirmed matching proxy-only worker with no capture receipt and an idle capture supervisor may continue serving without a new adapter. Guardian drains and reconciles its Job before a later adapter-demanding request, restores the confirmed proxy on a fresh identity, and sends the new request once. Unconfirmed release is not detached. Actual role loss and broken transport still trigger recovery.
- **Recovery inspection**: manual Recover may escalate an inconclusive PnP observation, not an ownership refusal. A same-folder schema-2 receipt pins the expected SWD instance across UAC. The privileged worker re-reads the receipt, checks the generation, and requires an actual elevated helper observation, before the helper verifies identity and state again under the device reservation. A missing pre-UAC match without a usable pin permits diagnostics only. Automatic startup does not initiate this fallback. Counts, exact lookup outcome and helper elevation are logged separately from topology preflight.
- **Desktop status**: command completion is not a capture assertion. Only a positive runtime capture flag with a running phase and enabled TUN permits the active TUN label. Unknown, interrupted, retrying and failed observations use a non-dismissible indicator independent of ordinary notifications and unsaved edits. This confirms runtime state, not packet delivery or fail-closed routing.
- **Self-contained folder**: Everything lives relative to `interconn-client.exe` (`bin/` for binaries, `data/` for preferences, encrypted DPAPI session, `runtime.lock`, `runtime-state.json`, and rolling JSONL logs under `data/logs/`).
- **Portable client: independent controls, one adapter**:
  - Forward runs a Rust policy forwarder, a local HTTP/SOCKS5 listener and an isolated `sing-box` core. None of these needs a virtual adapter by itself. The broker allocates a random `Interconn-<nonce>` name, not a device, before building the core configuration.
  - [Network](../client/src/v1/network.rs) starts one `marko-capture.exe --shared` with inherited JSONL pipes on the first capture or WG lease. Each role can attach first. Only the last release closes the owned Wintun ring. A stale lease cannot detach a successor, even after PID reuse. Recovery records the common PID once. Failure of the shared process affects both roles, not the separate mixed listener.
  - [Fabric](../client/capture/shared/fabric.go) classifies IP packets before gVisor. Active WG prefixes go only to the virtual `tun.Device` of wireguard-go. Other captured traffic goes to gVisor and the dedicated loopback TCP+UDP bridge with an ephemeral 48-hex secret. A reserved private destination without WG is dropped on this ring. This is not a firewall on other interfaces. Replies from the peer go to local overlay addresses on Wintun, including traffic to Windows listeners.
  - [Layout](../client/capture/shared/plan.go) applies reversible IP Helper deltas by owned LUID. Host-length WG addresses do not implicitly own a subnet: AllowedIPs supply the routes. SkipAsSource excludes the synthetic capture address from normal source selection when that family has a WG address. Capture detach removes its own DNS and routes, not the peer session. Incompatible prefix changes require stopping Forward and refreshing both profiles.
  - The dedicated `owned-wg` core outbound requires a matching live receipt and private IP, and binds the same random alias. The alias and prefixes participate in core identity. Outer UDP and bootstrap DoH stay pinned to the selected uplink. Peer and endpoint changes use in-place UAPI updates; unchanged DNS answers preserve roaming. The logical profile name `wg0` is not a portable adapter. The older separate service path still uses `--wg` with its own device.
- **TUN-safe hot-reload, offline cache, and selectable refresh route (`refresh.rs`, `forward.rs`)**:
  - Background refresh (configurable `refresh_interval_secs`: default `60`, valid `0` for manual-only or `10..=86400`, hot-updated without restart) and manual `Reload` run even while TUN capture is active:
    - Policy/rule/node changes with the same `dial_identity` swap in place in memory without restarting `sing-box` or TUN.
    - `dial_identity` changes stage and probe a candidate `sing-box` core off the traffic path, then swap atomically without restarting `marko-capture.exe`, Wintun, or OS routes.
    - `private_prefixes` changes while TUN is active refuse silent route drift, emit `restart_required`, and keep existing TUN routes until the user restarts/applies Forward.
  - Start choices are explicit: `start_latest` requires a validated publisher response and `start_cached` never requests the publisher during acquisition. Legacy `start` retains publisher-first fallback. DPAPI envelopes are scoped to normalized publisher and device; Forward additionally binds the variant. Pre-upgrade files with no origin cannot satisfy a new scoped lookup. WireGuard revalidates its own projection. Set up the selected uplink and verify the runtime before committing an online Forward cache entry.
  - `reload_current` acquires matching policy and dialer from one Selection for the document fetch, plans the API target with the ordinary DNS/routing implementation, then performs HTTPS through the selected route. `reload_direct` uses the bound direct outbound; neither manual operation rewrites the timer setting. Legacy `reload` follows preferences. Portable WG and Forward have separate outcomes, not a cross-role atomic transaction. Isolated SCM services have no shared in-memory Selection; explicit routes target Forward only.
  - Automatic routes: `current`, `current_then_direct` (opt-in retry on failed node connect only), `uplink` (legacy default) and `system` (OS route). No policy Reject fallback. `refresh_retry_secs` applies after failure, 0 reuses the normal period. `refresh_after_cached_start` schedules a background request after readiness only if periodic refresh is enabled. Queued requests preserve their route; identical pending triggers coalesce. The Forward worker waits for supervisor completion before fetching the next candidate. Each run has its own control state.
- **Diagnostics never break traffic**: Background uplink probes run off the traffic path; log verbosity never alters runtime behavior.

### 3. Domain Hints for IP-Only Flows (`client/src/v1/flow.rs`, `sniff/`, `dns/`)
- FakeIP restoration replaces a synthetic address with its domain. An unassigned address in a configured pool fails. Real IP addresses are **not** mapped back to historical DNS replies: unrelated names can share a CDN address.
- Only a name sniffed on this flow (HTTP Host, TLS SNI or QUIC Initial SNI) can accompany a real IP. It participates in matching and appears as `name:port (ip, tls|http|quic)`; the original IP is dialed. Without it, use process/IP rules and Final, not a guessed hostname.
- **To prevent DNS disclosure**, supply evidence available before resolution (e.g. authenticated TUN process metadata for a connection, or an explicit domain) and put a terminating reject before any branch that could resolve. A process rule does not cover separate application DNS requests. Proxy routing can still require DNS. Cover missing evidence explicitly.
- TCP: for IP destinations the SOCKS5/HTTP CONNECT success reply is sent before dialing so the client's first bytes can be read (up to 300 ms, 16 KiB) and then replayed upstream unchanged. Server-first ports (21, 22, 23, 25, 110, 143, 587, 3306, 5900) are never delayed. A dial failure after an optimistic reply surfaces as a closed stream rather than a SOCKS/HTTP error code.
- UDP: the first datagrams of a QUIC Initial towards an IP are held (at most 4 datagrams / 300 ms) while CRYPTO frames are reassembled, then delivered in order on the chosen flow. Non-QUIC datagrams are never held.
- TLS ClientHellos carrying Encrypted Client Hello (`0xfe0d`) yield no sniffed name: the visible SNI is a public front, not the target.
- DoH replies are cached per (endpoint, exit, name, type) for their TTL (positive answers capped at 1 h, negative answers at 5 min); served copies get the new transaction ID and aged TTLs. Uplink path probes stay uncached.

### 4. UDP ownership (Windows portable)

[Mixed and TUN](../client/src/v1/forward.rs) use the same [association](../client/src/v1/udp.rs). A successful loopback-only SOCKS5 request owns a TCP lifetime and a relay port, not a destination. Bind the first valid datagram to the expected source IP and optional port. Bad frames (including nonzero FRAG), mismatched sources or individual rejects are not control failures. A port is not a credential: a request with port zero still trusts local first use. No LAN UDP, relaxed remote endpoint matching, or cross-process isolation is implied.

| Owner and input | Transition and release |
| --- | --- |
| Go [bridge](../client/capture/udp_bridge.go) | gVisor endpoint → dedicated SOCKS association. The two pumps refresh one monotonic idle deadline (60 s). A separate control reader, cancellation, terminal failure or shared idle closes both and joins the pumps. The adapter DNS relay and WG packet path are separate. |
| Rust [event loop](../client/src/v1/udp/relay.rs) | Wait for any ready source or the nearest deadline. Check cancellation and TCP first; ingress EOF ends all destinations, core EOF retires just its transport. Process up to 32 packets per ready source, keeping undrained sources runnable. Flow idle is 60 s; association idle is 300 s. |
| [Target slot](../client/src/v1/udp/contract.rs) | Optional bounded sniff → ready → one outstanding plan → ready. Live replies are independent of additional planning. Each registration has a non-recycled token pair. Each queued direction is bounded by 64 packets and 256 KiB; queued bytes also have a process limit. Overload drops whole datagrams. |
| [Blocking executor](../client/src/v1/udp/jobs.rs) | Plan against the live selection, resolve or answer DNS, open a transport if needed. Never send queued application data in a worker. Only the original live ticket and policy epoch can accept completion. A stale job may finish synchronous I/O; its result cannot reopen a retired association. Publication rechecks even receive-only flows. |

The [Mixed tests](../client/src/v1/forward/udp_tests.rs) exercise one-way bursts while DNS stalls, invalid frames, control EOF and Stop. For a real-time bridge idle test, run `INTERCONN_UDP_SOAK=1 go test -race -count=1 -tags with_gvisor ./...` from `client/capture` on a Go race-supported host. These tests do not reproduce Windows driver failures.

### 5. Python Server (`server/`)
- Uses explicit module imports with an acyclic dependency graph.
- Immutable published artifacts hold JSON bytes; every candidate batch is checked against the real pinned `sing-box 1.14.12` binary before replacing the active generation.

## Running Tests

Follow [engineering acceptance and release](engineering.md) for prerequisites, the three consistency checks, CI/CD and real-device acceptance. From the repository root:

```bash
bash scripts/engineering.sh
```

For a prepared toolchain, `bash start.sh verify` runs just the [verification suites](../management/verify.py), including asset preparation, [server](../server/tests/README.md), management, [IRM-1](modules/README.md), Go, Rust, external fixtures, [Rust/Lean contracts](../tests/formal/README.md) and GUI. The menu and `bash start.sh fetch-assets` share the fonts, winit and optional GeoIP steps. A focused test is not the release check.

## Routing contracts

Use [IRM-1](modules/README.md) for configuration, matching, ordering and execution. See the [Windows mapping and tests](../client/docs/irm1.md) for scope and the CFG-A2 core-replacement regression. One Selection per Forward run publishes the policy and dialer together; a fresh read by an existing worker uses this same publication point. Lean checks implications of contracts, not the binary.

## Historical routing review (2026-12-14)

The DNS history examples below describe the old client. Real IP flows no longer consult previous DNS answers.

The [ICR1 owner record](routing-review-icr1.md) distinguishes definition quality, UB classification and support for retaining the implementation. The [contract review](routing-contract-review.md) includes counterexamples, proposed invariants and acceptance cases for Windows Forward. Neither changes the runtime guarantees above.

### Desktop view and result boundaries

- The portable folder probe precedes startup recovery and drops its lock immediately. Only the existing broker or recovery guard can actually own the directory. A conflict selects a read-only explanation; checking again re-enters the originating flow. Foreground handoff is best effort and targets a visible, older process of the same executable path. It never kills a process or treats a title/PID alone as proof.
- RefreshControl.begin records a monotonic-per-worker attempt time and trigger. record commits a separate bounded last manual snapshot for Current, Direct or Manual. Timers cannot overwrite it. A UI request starts one pending record per intended participant. Neither a successful enqueue nor a stale or different-path report is success. A matching report after dispatch settles each record. Missing reports become unknown after 60 seconds, not successful. Late reports may resolve them. The worker does not assign a global transaction ID: wall-clock changes, concurrent other controllers on the same route and separately upgraded Windows workers limit correlation. A dual refresh is not atomic.
- Role evidence: running takes precedence over absent assignment; unassigned is not applicable, a failed service query or pending adapter release is unavailable, a confirmed stopped configured role exposes Start, incomplete evidence is unknown. Runtime transitions never depend on the theme.
- Theme files are local data. The parser bounds JSON size, numeric drawing parameters and palette references, and resolves both polarities before selection. Theme paths cannot load scripts, fonts, remote content or bitmap art. The shell uses native vector geometry for charts and backgrounds, the baseline status dot and text navigation, and the default window icon. English is the default. Simplified Chinese is an explicit local preference, independent of the two UI themes (Endfield and Original). Only endfield.theme.json can override the Endfield slot; device names, remote labels and raw diagnostics remain data. Theme selection and tuning persist separately from network settings.

- Animation is a view-only projection. Each control stores either a settled value or a timed transition with a monotonic start; reversing starts from the current interpolated value. Page or receipt identity changes start a reveal. Only pending receipts and active transitions request further frames. Reduced motion snaps controls and keeps status text without a looping meter. No animation issues a command or completes a receipt.
- A session-local paired traffic history holds at most 7,200 samples and one hour. Counter regression, missing samples or a stopped Forward reset history. Both pages share the selected range. The graph retains the highest-rate measured pair per display bucket, not a sum of unrelated peaks. Missing history is empty, not a zero measurement.

### Dashboard launch source

The [dashboard](../client/interconn-iced-ui/src/dashboard.rs) maps status and local drafts to a typed source. The [menu](../client/interconn-iced-ui/src/source_menu.rs) owns only visibility and hover. It sends a Launch choice, never an operation string. The UI rechecks the selected source and readiness at click time. The worker still owns all cache, device and profile validation.

| State or event | Sources / transition |
| --- | --- |
| Stopped, matching cache | Selectable, default Cached. Same-target status polls keep the explicit choice. |
| Stopped, no match | Latest only. A stale Cached click is rejected, never converted into a fetch. |
| Different profile draft | Hide stale age; default Latest. Explicit Cached is validated after Configure. |
| Start while busy, locked, unknown or running | No dispatch. Setup uses its existing Latest-only path. |
| Confirmed running, changed profile or credential edit | Clear the in-memory choice. No launch source is persisted. |
