# Architecture & Engineering Contracts

## Module Layout

```text
cli.py                       Thin CLI entrypoint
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
  tests/                     unit/ and integration/ suites; fixtures/ and reference/ support
client/                      Rust client workspace
  src/contracts/             Opaque types, typestate transitions, restrictive traits
  src/implementation/        Filesystem, network, and core process implementations
  src/v1/                    Windows portable runtime: forwarder, UDP relay, DNS, egress binding,
                             capture supervisor, refresh/cache, WireGuard supervisor, desktop broker
    flow.rs                  Per-flow planning: FakeIP restore, domain hints, policy decision
    http1.rs                 Bounded HTTP/1.1 framing shared by DoH and uplink-bound refresh
    refresh.rs               TUN-safe refresh control, DPAPI profile cache, uplink-bound HTTPS transport
    wg.rs                    Native wireguard-go subprocess client and in-place reconfigure supervisor
    sniff/                   Pure HTTP Host / TLS SNI / QUIC Initial SNI parsers
    dns/                     FakeIP table, DoH transport, TTL response cache
  capture/                   Go Wintun packet capture, native wireguard-go engine (`wgengine/`), and process lookup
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
- **Independent subsystems**:
  - **Forward** runs an isolated `sing-box` outbound core + Rust policy forwarder (`127.0.0.1:10808` mixed HTTP/SOCKS5 listener always active while Forward runs).
  - **TUN Capture** (`marko-capture.exe`) connects to Forward over a dedicated loopback TCP+UDP bridge with a per-session ephemeral 48-hex secret. If TUN exits, Forward's mixed proxy and WireGuard stay up.
  - **WireGuard** runs a native Go `wireguard-go` engine embedded in `marko-capture.exe --wg` (driven over JSONL stdin/stdout), creating an `InterconnWG` Wintun adapter (`wg0`) with incremental `winipcfg` address/route/MTU updates and `BindSocketToInterface4/6` uplink pinning. Peer, endpoint, AllowedIP, and uplink changes apply in place via UAPI `IpcSet` without tearing down `wg0`, and DDNS peer hosts are re-resolved over an uplink-bound bootstrap DoH dialer (updating endpoints only when DNS moves, preserving roaming). Stopping Forward keeps WireGuard connected.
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

Run these Bash commands from the repository root. Use a Python environment with `requirements-menu.txt` installed. Tests that validate generated profiles run **sing-box 1.14.2**: set `SING_BOX` to its executable path if it is not at `/usr/local/bin/sing-box`. Set `SING_BOX_SUB` for the subscription converter if it is not at `/usr/local/bin/sing-box-sub`. The [IRM-1 proof check](modules/README.md) needs Lean 4.19.0 on PATH.

The [server tests](../server/tests/README.md) exercise the Python service. The separate [cross-component checks](../tests/formal/README.md) generate inputs in Python and check Rust observations in Lean.

```bash
# Prepare the rule asset once for integration tests (downloads the pinned DB)
python3 -c 'from management.assets import ensure_geoip_foreign; ensure_geoip_foreign(".")'

# Server: run both suites, or select just one
python3 -m unittest discover -s server/tests -t .
# python3 -m unittest discover -s server/tests/unit -t .
# python3 -m unittest discover -s server/tests/integration -t .

# Management
python3 -m unittest discover -s management/tests -t .

# Rebuild the IRM-1 modules and audit their axiom dependencies
python3 cli.py check-lean --audit

# Rust client unit & contract tests
(cd client && cargo test)

# Randomized Rust contract checks, including F1
python3 tests/formal/run.py --seed 1616 --count 128

# Go TUN capture unit tests
(cd client/capture && go test -tags with_gvisor ./...)

# Desktop GUI host tests (layout, offscreen rendering, virtualization)
(cd client/interconn-iced-ui && cargo test --bin interconn-iced-ui)

# Focused Windows packaging checks: file allowlist, checksums and asset cache
python3 -m unittest management.tests.test_windows_release
```

## Routing contracts

Use [IRM-1](modules/README.md) for configuration, matching, ordering and execution. See the [Windows mapping and tests](../client/docs/irm1.md) for scope and the CFG-A2 core-replacement regression. One Selection per Forward run publishes the policy and dialer together; a fresh read by an existing worker uses this same publication point. Lean checks implications of contracts, not the binary.

## Historical routing review (2026-12-14)

The DNS history examples below describe the old client. Real IP flows no longer consult previous DNS answers.

The [ICR1 owner record](routing-review-icr1.md) distinguishes definition quality, UB classification and support for retaining the implementation. The [contract review](routing-contract-review.md) includes counterexamples, proposed invariants and acceptance cases for Windows Forward. Neither changes the runtime guarantees above.
