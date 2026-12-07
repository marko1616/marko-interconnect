# Application routing / desktop client v1

This implements the application-dispatch slice of the 2026-11-14
marko-interconnect draft, with Rust replacing the proposed Go endpoint agent.
It does not implement mesh, grants, TUF, a WFP driver or nftables isolation.

## Scope and failure boundary

`force_proxy_chain=true` means **a matched flow inside sing-box must use the named
chain, ahead of ordinary app/direct/overlay/region rules; the generated graph has
no direct fallback**. This applies to TCP and supported UDP, IPv4 and IPv6.
An HTTP-only hop cannot transport UDP: failure must remain failure.

This is NOT a host-level kill switch. The API explicitly returns
`enforcement_scope="sing-box-routing"` and `host_kill_switch=false`.
Process names are routing hints, not tamper-proof identities. Unmatched/unidentified
traffic follows the existing default policy. Stopping/crashing the core can restore
OS connectivity. A Windows system DNS service may lose original app attribution;
shared cache, app children and unobserved traffic are not solved by a process-name
rule. For strict isolation the draft still requires separately verified WFP or
managed Linux UID/cgroup/netns + firewall enforcement. Do not label this client
as host-strict or use it as an access-control boundary.

Choose TUN/both for system traffic capture and grant the core the platform's
required privileges. `mixed` only sees applications configured to use the local
proxy; a remote application's process identity is not discoverable.
Android package matching remains the existing sing-box Android app's job, not a
new Android Rust executable. Do not run a second core over an existing TUN owner.

## Settings and ordering

Existing documents work unchanged. In `shared`, optional `proxy_chains` maps names
to `{ "hops": [<sing-box proxy outbound>, ...] }`. Hops are ordered by actual
traversal: **device -> hops[0] (entry) -> hops[1] -> ... -> exit -> destination**.
One to eight hops per chain, at most 32 chains. Use only proxy protocols, not
DIRECT/selectors/WireGuard endpoints. The compiler owns tag, detour, DNS resolver
and interface routing fields; manual overrides are rejected. The pinned core
checks all other protocol-specific fields. Chains are included only in devices
that reference them; subscription-node selectors remain unchanged.

Optional device fields:

- `platform`: `android`, `linux`, `windows` (required when rules are nonempty).
- `application_rules`: at most 256 objects with `id`, exactly one of
  `package_name` / `process_name` / `process_path`, `route`, `force_proxy_chain`.
- A matcher holds 1–128 literal names. Values in one list mean OR. Matching uses
  exact core string semantics, **not regex, basename guessing or case folding**.
  For Windows copy the actual casing observed by the core; full paths use JSON
  escaped backslashes. Paths must be absolute. Android uses package names only.
- `route`: `direct`, `reject`, `proxy`, `sg`, or `chain:<name>`. `proxy`/`sg` require
  that device's corresponding selected service. Non-reject rules require DNS.
- `force_proxy_chain` is an actual boolean, not a string. True requires a chain.
  False does not force DIRECT and does not enable a fallback: it is an ordinary
  application routing choice. Omit the whole rule to inherit destination routing.

Forced rules are stable-sorted ahead of other app rules; then first match wins.
Duplicate identities in the same matcher are rejected (case-insensitive duplicate
checking on Windows conservatively avoids ambiguous declarations). Path and name
matches may overlap; forced precedence then list order resolves that explicitly.
All application rules precede ordinary destination/overlay/direct rules, so even
LAN and private destinations do not bypass a matching forced chain.

With app policy enabled, DNS interception runs before terminating app routes.
Static host records remain authoritative; subsequent app resolution and DNS
queries use a DoH resolver detoured through the chosen route/chain. The entry-hop
hostname still needs bootstrap DNS before the chain exists; later hop resolver
traffic goes through the previous hop. DNS failures never choose an ISP fallback.
This guarantee concerns attributable captured queries, not every OS-originated DNS
query. There is no claim that an exit's geographical location is verified.

## APIs (GET, existing per-device Bearer or key authentication)

| Path | Response |
| --- | --- |
| `/api/config` | Existing plain sing-box JSON, now with app routing |
| `/api/policy` | Version, platform, ordered rules, chain hop counts, scope, revision; no node credentials |
| `/api/policy/resolve?process_name=curl` | matched, rule_id, route, force_proxy_chain, scope |
| `/api/policy/resolve?package_name=org.example.app` | Equivalent Android lookup |
| `/api/policy/resolve?process_path=<URL-encoded-path>` | Full executable path lookup |
| `/api/client-bundle` | version=1, device_id, revision, policy, profile in one response |

Resolve accepts name and path together and applies the same priority as emitted
rules. No match returns `matched=false`, `route=default`, `force_proxy_chain=false`.
Lookup is explanatory, not proof that the actual OS flow has that identity.

401: wrong/currently revoked key. 400: invalid/duplicate query parameter.
503: unreadable/invalid server settings (not credential revocation), no checked
snapshot or selected client policy changed but has not yet
successfully published. Policy/profile are not served from different generations.
All responses are no-store; request URLs are not logged. POST is not a policy
write API. Edit the private settings and Render to change policy, as before.
Legacy profile URLs retain the same app constraints, never strip them.

Bundle revision = SHA-256 of compact, sorted-key UTF-8 JSON
`{"policy": <policy without revision>, "profile": <profile>}`. HTTPS and per-device
authentication establish trust; the hash is consistency detection, **not a signature
or anti-rollback sequence**. API downtime keeps the last accepted local policy;
there are no expiring grants or offline revocation promises in this version.

## Guided desktop setup / maintenance

1. In the existing server settings editor, add the device's platform, selected
   services, ingress and application rules; configure private chain credentials.
   The example uses reserved addresses and is not a working endpoint.
2. In the existing Python menu choose Render, Build service image, Start service.
   Retain the old deployment path / Compose project name. A rename of the display
   name must not create a second stack or orphan the original service.
3. In **Build Linux and Windows Rust clients**, select platform, then backend.
   Review the target-library installation prompt. Builds do not need server keys
   and never start, install or elevate a client. Back returns before effects.
4. Use the Rust client's `init` subcommand to create its settings template. In an
   editor fill `server` (HTTPS base, optional path prefix), exact `device_id`, local
   `sing_box` executable path, `key_file`, `state_dir`, and `poll_seconds` (10–86400).
   Paths are relative to the settings file, not a PATH-selected executable.
   Store only the device token in the key file. Linux: key 0600 and state 0700.
   Windows: use a user-private directory/ACL; inherited Windows ACLs are not
   configured or audited by this program. Do not put state on a shared directory.
5. Use `sync` to download and validate without starting the core. `status` shows
   the last selected revision, **not** proof the core or host firewall is running.
   `explain` accepts package/name/path flags and consults the authenticated API.
6. Stop the previous core using its existing manager before using `run`. The Rust
   client runs in the foreground, owns its child core and polls for changes.
   TUN needs the appropriate platform privileges; the client never auto-elevates.
   Ctrl+C (and SIGTERM/SIGHUP on Linux) shuts down its child. No systemd/Windows service is silently installed.
7. A failed download/check leaves current configuration untouched and reports stale.
   Authentication revocation (401/403) stops the managed core. A valid update is
   checked before stopping the old core; failure to start the replacement ends the
   client rather than silently reinstating a potentially weaker old policy. A pending
   activation record also prevents a subsequent offline restart from choosing that
   older policy; a successful activation or explicit sync clears the pending state.
   Core exit is detected; no direct fallback profile is started. Remember the OS
   boundary above. Last-good offline startup is permitted only after rechecking.

The core must be the separately installed **sing-box 1.14.2**. It is not bundled
into the Rust executable. Existing rescue access must remain separately available.
Each revision's config and bundle are saved in its own state subdirectory; an
atomic current pointer and an exclusive state lock prevent mixed revisions and
concurrent sync/run. State contains node credentials: do not publish it. Historical
revisions are not automatically pruned or uploaded.

## Cross compilation

CLI options: `build-clients`, `--platform all|linux|windows|native`,
`--backend cargo|zig|cross`, optional `--install-targets` for rustup. The same choices
are exposed in the interactive menu. Cargo uses the committed Cargo.lock and
`--locked`; tool failures propagate nonzero status.

| Platform | Target | Prerequisites |
| --- | --- | --- |
| Linux x86-64 | x86_64-unknown-linux-musl | Rust >=1.85 + musl linker or Zig |
| Windows x86-64 | x86_64-pc-windows-gnu | Rust target + MinGW-w64 linker/tools or Zig |
| Native | Cargo host default | Host Rust compiler/linker |

Zig backend runs on a Unix build host, creates local target-specific linker
wrappers and uses `zig cc`, `zig ar`, `zig dlltool` and Zig libunwind; a host C linker is still needed for Cargo build scripts.
`cross` uses the installed cross tool and its container engine, separately from
our service Compose runner; this backend does not implement automatic sudo.
No automatic toolchain version upgrades or system package installation occur.
Artifacts are under `dist/<target>/`; `dist/build-manifest.json` records hashes and
sizes. Generated target/cache files and client secrets are ignored by Git.
ARM targets and a native Windows runtime test are not implied by x86-64 builds.

The Python entrypoint now consistently uses Typer + Questionary + Rich; its
pinned dependencies are in requirements-menu.txt and belong in a virtualenv.
Existing command names remain. Docker maintenance no longer requires private
settings; only build/start validate them. Docker uses the maintained Compose
plugin. Automatic sudo is limited to a confirmed local socket permission denial
and preserves the same context/host and configuration path. No legacy Compose
fallback, socket chmod, group or sudoers modification is performed.

## Acceptance matrix

| Scenario | Local verification / required field verification |
| --- | --- |
| Normal | Real Linux process-name routing through two loopback HTTP proxy hops |
| Rule precedence | App constraints before direct/overlay/region in all three modes and legacy URLs |
| Failure | Entry forwarding outage cannot return the direct responder |
| Recovery | Restored entry resumes traffic through the two-hop chain |
| Update | Wrong schema/core-check failure, pending publication, auth isolation, atomic local state |
| Build | Linux ELF and Windows PE cross compilation; native Rust tests |
| Not verified here | Windows execution/TUN, Android package attribution, actual remote chains, OS crash-time isolation, live reverse proxy/deployment |

Source semantics checked against sing-box v1.14.2
[route options](https://github.com/SagerNet/sing-box/blob/v1.14.2/option/route.go),
[rule matchers](https://github.com/SagerNet/sing-box/blob/v1.14.2/option/rule.go),
[dialer detour](https://github.com/SagerNet/sing-box/blob/v1.14.2/option/outbound.go).
Docker command shape checked against the maintained plugin's
[exec definition](https://github.com/docker/compose/blob/v5.0.0/cmd/compose/exec.go).

For the Linux → Windows x64 happy path, open the menu with
`nix-shell scripts/windows-build-shell.nix --run 'python3 cli.py'` and choose
the Rust client build, then Windows. The equivalent direct entry is
`python3 cli.py build-clients --platform windows`. The automatic backend
uses Zig and Rust 1.85.1, checks for the Windows GNU target, and provisions
missing Rust components before invoking Cargo. The first build can download
tools and crates; it does not require a rustup default. Rustup and Cargo
data default to client/target/{rustup,cargo-home}; explicitly supplied homes
are respected. No user shell setup is needed. Explicit backend options still
select the manual build path. The separate build-capture action sets all Go
cross-compilation variables internally.
