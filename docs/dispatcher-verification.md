> Historical validation of the pre-modularization increment. Current architecture and validation are in [architecture.md](architecture.md) and [refactor-verification.md](refactor-verification.md).

# Dispatcher increment verification

## Baseline and preserved work

- Source: https://github.com/marko1616/singbox-config-service.git main.
- Confirmed base: `61e551d4fab0a952132faecdc2b214723429a91a`.
- Base is byte-identical to the previous composition + per-subscription rename
  final delivery; `eed75a89a01736f6f2e1d4b2558b54c63ac68c52` is its ancestor.
- The older canonical checkout (`3904ad16b225045bd04510697291fb0900da8fb9`)
  and existing worktrees were not modified. Work is on `feat/dispatcher-app-routing`.
- Remote main was rechecked before packaging and still matched the selected base.
- No private subscription/key read, real provider fetch, deployment, public push,
  GitHub repository rename, host firewall change or service installation.
- Display/product naming changes to marko-interconnect-dispatcher; old deployment
  directory, Compose service identity and SINGBOX environment names remain compatible.

## Verified locally

| Check | Result |
| --- | --- |
| Python unittest suite | 126 passed |
| Rust tests, including explicitly enabled real-core integration | 10 passed |
| Pinned core / converter | sing-box 1.14.2 / sing-box-sub v1.0.4 |
| Rust / Zig toolchain | Rust 1.85.1 / Zig 0.14.1 |
| Cross-language bundle | Python publisher fixture accepted by Rust, including Unicode node tag |
| Actual network path | Linux curl process -> entry HTTP proxy -> exit HTTP proxy -> fixture response |
| Entry outage / recovery | No direct fixture hit on outage; restored entry resumes chain traffic |
| Platform/config combinations | Android package and Linux/Windows process configurations pass real core check in three routing modes |
| Publication consistency | Changed app policy blocks stale config/policy/bundle until checked publication |
| Auth | Per-device isolation, incorrect key rejection, invalid server settings treated as 503 outage |
| Client storage | Exclusive lock, atomic selection, failed checks preserve current; interrupted activation retains pending policy |
| Client core lifecycle | Real core check/start/loopback listener/stop; invalid protocol rejected |
| CLI | Typer help, build command, failure propagation, mocked scoped Docker privilege/maintenance cases |
| Image source layout | Isolated Dockerfile source set imports and serves health endpoint; application_policy.py included in dockerignore allowlist |
| Linux build | x86_64-unknown-linux-musl ELF64, no dynamic interpreter; version/init/no-overwrite smoke checks |
| Windows build | x86_64-pc-windows-gnu PE32+ (AMD64); imports OS DLLs, no extra MinGW runtime DLL shipped |
| Whitespace | git diff --check passed |

Cargo.lock is committed. The Python CLI actually built both targets, including
Zig archiver/dlltool wrappers and Windows unwind/runtime link adaptation. This is
not merely a `cargo check` or mocked cross-build. Artifact checksums and the final
signed delivery commit are recorded in the package manifest.

`sing-box check` is not runtime health or complete reference resolution. The
client independently checks startup survival before marking an activated revision;
it still does not claim a successful business path from process survival alone.

## Unverified / out of scope

- Native Windows execution, TUN/admin privileges, native Android package attribution.
- Linux TUN/netns/nftables and Windows WFP kill-switch enforcement (not implemented).
- Actual remote multi-hop endpoints, UDP/IPv6 runtime behavior, OS DNS attribution.
- Public TLS/reverse-proxy path, production Docker daemon/sudo authentication.
- Anti-rollback signed distribution, expiring grants, mesh/service authorization.

HTTP request/auth/redirect behavior was exercised against loopback fixtures; TLS
trust is provided by the pinned Rust TLS library and HTTPS-only client settings,
not a production TLS deployment test. Native Linux process-routing tests do not
establish equivalent Windows/Android behavior. Keep a separate rescue profile.
