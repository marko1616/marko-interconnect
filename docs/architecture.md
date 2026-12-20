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
skills/type-driven-development/  Static type-contract engineering rules (Rust/Haskell)
```

## Key Design Boundaries

### 1. Rust Type Contracts (`client/src/contracts/` vs `implementation/`)
- Contract files declare opaque domain types, state tags, and sealed traits only; concrete I/O and constructors live in separate implementation files.
- `BundleVerification` enforces the staged pipeline `Received -> ContractChecked -> CanonicalBundle -> Verified` with no public bypass or unchecked deserialization.
- `Revision` activation transitions (`Staged -> Pending -> Running -> Active`) consume prior states and borrow `LockedStore` + `CheckedCore`, preventing reuse or premature lock release.
- On the Windows v1 TUN ingress (`client/src/v1/forward.rs`), `ProcessName` is an opaque validated type constructed only on the authenticated loopback `IngressSource::Tun` bridge (never on the public `Mixed` proxy listener).

### 2. Windows Portable Runtime Isolation (`client/src/v1/`)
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
  - The last verified `(policy, dial)` documents are persisted DPAPI-sealed (`data/profile-cache/` in portable mode, `private/profile-cache/` in service mode) so startup can fall back (`offline_fallback`) when the publisher is unreachable.
  - Background refresh supports two selectable routes in Settings: `uplink` (default: HTTPS pinned to the selected physical uplink through Forward's bound `direct` outbound, bypassing TUN and FakeIP) and `system` (OS routing / policy-routed through TUN).
- **Diagnostics never break traffic**: Background uplink probes run off the traffic path; log verbosity never alters runtime behavior.

### 3. Domain Hints for IP-Only Flows (`client/src/v1/flow.rs`, `sniff/`, `dns/`)
- FakeIP restoration replaces a synthetic address with its domain. An unassigned address in a configured pool fails. Real IP addresses are **not** mapped back to historical DNS replies: unrelated names can share a CDN address.
- Only a name sniffed on this flow (HTTP Host, TLS SNI or QUIC Initial SNI) can accompany a real IP. It participates in matching and appears as `name:port (ip, tls|http|quic)`; the original IP is dialed. Without it, use process/IP rules and Final, not a guessed hostname.
- **To prevent DNS disclosure**, supply evidence available before resolution (e.g. authenticated TUN process metadata for a connection, or an explicit domain) and put a terminating reject before any branch that could resolve. A process rule does not cover separate application DNS requests. Proxy routing can still require DNS. Cover missing evidence explicitly.
- TCP: for IP destinations the SOCKS5/HTTP CONNECT success reply is sent before dialing so the client's first bytes can be read (up to 300 ms, 16 KiB) and then replayed upstream unchanged. Server-first ports (21, 22, 23, 25, 110, 143, 587, 3306, 5900) are never delayed. A dial failure after an optimistic reply surfaces as a closed stream rather than a SOCKS/HTTP error code.
- UDP: the first datagrams of a QUIC Initial towards an IP are held (at most 4 datagrams / 300 ms) while CRYPTO frames are reassembled, then delivered in order on the chosen flow. Non-QUIC datagrams are never held.
- TLS ClientHellos carrying Encrypted Client Hello (`0xfe0d`) yield no sniffed name: the visible SNI is a public front, not the target.
- DoH replies are cached per (endpoint, exit, name, type) for their TTL (positive answers capped at 1 h, negative answers at 5 min); served copies get the new transaction ID and aged TTLs. Uplink path probes stay uncached.

### 4. Python Server (`server/`)
- Uses explicit module imports with an acyclic dependency graph.
- Immutable published artifacts hold JSON bytes; every candidate batch is checked against the real pinned `sing-box 1.14.2` binary before replacing the active generation.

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
