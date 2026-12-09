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
  data/, schema/, templates/, tests/
client/                      Rust client workspace
  src/contracts/             Opaque types, typestate transitions, restrictive traits
  src/implementation/        Filesystem, network, and core process implementations
  src/v1/                    Windows portable runtime: forwarder, UDP relay, DNS, egress binding,
                             capture supervisor, diagnostics, desktop broker/launcher
  capture/                   Go Wintun packet capture + Windows TCP/UDP process lookup
  interconn-iced-ui/         Native GPU-accelerated desktop GUI (iced + wgpu / tiny-skia fallback)
  windows-selector-pipe/     Windows named-pipe ACL and takeover guard crate
  tests/                     Rust contract/integration tests and static wiring checks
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
  - **WireGuard** runs its own isolated `sing-box` process and system interface, independent of Forward start/stop.
- **Diagnostics never break traffic**: Background uplink probes run off the traffic path; log verbosity never alters runtime behavior.

### 3. Python Server (`server/`)
- Uses explicit module imports with an acyclic dependency graph.
- Immutable published artifacts hold JSON bytes; every candidate batch is checked against the real pinned `sing-box 1.14.2` binary before replacing the active generation.

## Running Tests

```bash
# Python server & management tests
pytest server/tests management/tests

# Rust client unit & contract tests
cd client && cargo test

# Go TUN capture unit tests
cd client/capture && go test -tags with_gvisor ./...

# Desktop GUI host tests (layout, offscreen rendering, virtualization)
cd client/interconn-iced-ui && cargo test --bin interconn-iced-ui

# Portable static wiring & English-only asset check
python3 client/tests/desktop/portable-source.py
```
