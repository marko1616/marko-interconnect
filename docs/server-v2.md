# Server Configuration Guide (v2)

The server (`python -m server`) pulls HTTPS node subscriptions, probes node health with **sing-box 1.14.12**, compiles per-device routing policies, and listens on `0.0.0.0:8787` inside the container. [Compose](../compose.yml) publishes it on the host at `127.0.0.1:8787` only. Use Linux x86-64 and Docker Compose v2.

Reference files:
- JSON Schema: [`server/schema/config-v2.json`](../server/schema/config-v2.json)
- Example settings: [`docs/examples/v2/settings.example.json`](examples/v2/settings.example.json)
- Example secrets: [`docs/examples/v2/secrets.example.json`](examples/v2/secrets.example.json) *(synthetic placeholders only — replace locally and never commit real keys)*
- Custom selectors example: [`docs/examples/v2/custom-selectors.json`](examples/v2/custom-selectors.json)

## Core Concepts

A v2 configuration splits cleanly into six pieces:

1. **Catalog (`catalog`)**: Subscription feeds, optional static nodes, per-source `rename_rules`, and health-check settings.
   - Each subscription can use `update_policy: "poll"` (periodic `interval_seconds`) or `"startup"` (fetched once at publisher startup and cached on disk as `0600`).
   - `rename_rules` apply Python regexes per source (`$1`–`$99`, `$index` zero-padded counter, `capture_defaults`). Region/country detection runs on the original node name before renaming.
   - Health probing verifies nodes against Google + CacheFly (60/40 score) and caches results for `probe_interval_seconds`.
2. **Targets (`targets`)**:
   - **Country groups**: Built-in ISO 3166-1 country recognition (offline Debian `iso-codes` table; supports Alpha2, Alpha3, numeric codes, English/Chinese names, flags).
   - **Custom selectors**: Named selector groups filtered by source/country/pattern, optionally referencing other selectors (validated acyclic).
   - **Proxy chains**: The [native sing-box compiler](../server/compiler.py#L184) links ordered hops with `detour`. The [Windows v1 Forward projection](../server/v1_projection.py#L116) rejects a `chain` route target with `v1_unsupported_target`.
3. **Routing (`routing`)**: Reusable match atoms (domains, suffixes, IPs/CIDRs, remote rule-sets, app/process matchers), named rules (`match.any -> route`), and ordered policies evaluated first-match with an explicit `final` target.
4. **Networks & Device Attachments (`networks` / `devices`)**: Shared WireGuard server peer definitions and per-device addresses/private keys. System WireGuard interfaces are validated independently from forward subscriptions.
5. **DNS (`dns`)**:
   - `bootstrap` resolver uses DoH over an IP literal (default `https://223.5.5.5/dns-query`, overridable via `SINGBOX_BOOTSTRAP_DOH`) so node hostnames resolve without leaking cleartext DNS.
   - Static `hosts` entries take precedence over rule DNS. In native profiles, exact pins skip subsequent resolver actions, not the route or reject rules. A pin for one name does not cover its subdomains.
6. **Secrets (`secrets`)**: Stored in a separate private local JSON file (`0600`) referenced by key name; secrets are never exposed on public policy APIs.

## DNS privacy

If a name misses all rules, Windows may query DNS via the default route before classifying the returned IP. Rejecting that IP cannot undo the query. To prevent disclosure, supply a domain or reliable TUN process identity and reject the request before any rule can authorize resolution. Cover missing evidence and separate application DNS requests as well. See the [guard example](modules/Configuration.md) and [Windows behavior](../client/docs/irm1.md).

## First publication

Use a domain pointing to this host and an HTTPS reverse proxy. If you already run one, forward requests unchanged to `127.0.0.1:8787`; do not cache profiles or log request URLs with keys. If using a path prefix, strip that prefix before forwarding. Use the domain root for the simplest setup.

For a dedicated host with Caddy installed, public DNS pointing here and ports 80/443 available to Caddy, paste the following in Bash. Enter just the hostname. This creates a new local [Caddyfile](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy), not a replacement for an existing service. Keep this first terminal open for the trial. Use your service manager for a permanent site.

```bash
(
  set -eu
  read -rp 'Public hostname: ' domain
  [[ "$domain" =` ^[a-zA-Z0-9.-]+$ ]] || { echo 'Use just the hostname.'; exit 1; }
  site=$(mktemp -d)
  printf '%s {\n  reverse_proxy 127.0.0.1:8787\n}\n' "$domain" > "$site/Caddyfile"
  caddy run --config "$site/Caddyfile" --adapter caddyfile
)
```

In a second terminal at the checkout root:

```bash
bash start.sh setup
```

Paste your domain and subscription. Input for the subscription is hidden. Type `:back`, `:save` (private draft) or `:quit` at an input prompt. Confirm the file preview. New settings are v2 in `private-config/settings.json` with a separate private secrets file and independent phone and Windows keys. Existing settings are reused. When prompted, check the current service first; if ready, you can go straight to pairing without a restart. Otherwise confirm the render, Docker build and service start. Wait for **Ready**. Check the same domain in a browser at `/healthz`: look for `"ready": true` and `"stale": false`. If local status succeeds but the browser fails, check DNS, HTTPS and proxy forwarding.

Select **windows** to copy the connection string into the desktop client; for **phone** import the URL into SFA. Use `bash start.sh pair` to show it again in a private terminal. The pairing data comes from rendered settings, so publish changes before sharing. Treat the entire line as a secret.

For SFA (sing-box for Android), use the native phone profile URL, not the Windows pairing string. Match the app’s embedded core to **1.14.12** and refresh the remote profile after the publisher has successfully refreshed. This update changes the core pin, not the pairing URL or settings schema. The publisher checks profiles with the Linux core; Android VPN permission, routing and device connectivity still require an on-device check.

## Resume or diagnose

| Command | Result or next action |
| --- | --- |
| `bash start.sh` | Open the menu, including migration for existing private settings. |
| `bash start.sh init` | New v2 settings and render only. Does not start Docker. Run `bash start.sh setup` to continue. |
| `bash start.sh status` | Shows Compose state, publication stage, last success and sources. Ready: 0. Stopped/unreachable/pending: 1. Stale but usable: 2. |
| `bash start.sh diagnose` | Inspect a degraded publication. Check source availability. If the source requires restart, restart the service after confirming disruption. |
| `bash start.sh logs` | Inspect startup problems locally. If stopped or setup timed out, check status, then resume setup when needed. |
| `bash start.sh render` | Re-render after advanced edits; wait for publication and recheck status. |

If Compose cannot read a damaged project configuration, use `docker ps --filter label=com.docker.compose.service=config`. Check the exact project directory with `docker inspect` before using `docker stop` on that single container ID. Do not stop other projects or remove data. Repair the settings and resume setup as the original user.

## IPv6 node probes

The publisher runs its checks inside the `config` container, not on the host
or the receiving device. A missing IPv6 route here can remove otherwise healthy
nodes from every published profile. With INTERCONN_IPV6 unset, the original
project network and IPv4 behavior are unchanged.

Use **Publisher IPv6 (check / enable / disable)** in the local menu, or
run the equivalent commands as the project owner on the Linux publisher:

    bash start.sh ipv6 check
    bash start.sh ipv6 enable
    bash start.sh ipv6 disable

The project Python environment also supports the same arguments via cli.py.
The CLI probes the local system Docker socket and may request sudo for Docker
only. It refuses remote contexts and shell overrides for INTERCONN_IPV6.

- **Check** (also the default without an action) compares the configured bridge
  and running container, asks the kernel for a public IPv6 route on both host
  and publisher, and checks TCP ports of eligible static endpoints. No test
  bridge, switch or subscription refresh. Exit 2 means the container lacks an
  IPv6 route (Linux errno 101: network unreachable), 1 an execution error.
  Exit 0 only establishes a route; TCP reachability does not test Hysteria2.
- **Enable** needs a running publisher, Engine 27+ with automatic IPv6 subnet
  allocation, iproute2 and at least one public IPv6 literal VLESS or Hysteria2
  static node. First confirm a temporary dual-stack bridge. Docker may change
  forwarding or firewall policy even after the bridge is removed. Verify an
  independent SSH rescue path, especially with dynamic router advertisements.
  Do not disable packet filtering or enable forwarding blindly.
  When forwarding is off and a default route comes from RA, the CLI
  distinguishes kernel RA from NetworkManager's userspace client. For
  `accept_ra=0`, it requires nmcli to confirm an active connection on
  that interface, automatic IPv6 routes and the same default gateway.
  Kernel-dependent `accept_ra=1` still blocks a forwarding change. These
  checks run again after confirmation. No sysctl or NetworkManager settings
  are written by the CLI. Do not change RA settings to bypass the guard.
  The same local image receives only eligible static outbounds on stdin,
  without host mounts or Docker logs. Google and CacheFly must both pass for
  at least one IPv6 node and one IPv4 fallback per region with IPv4 candidates.
  The results of this isolated test do not override normal publisher health checks.
- After successful preflight, a separate confirmation sets INTERCONN_IPV6=true
  in the project .env file and recreates only config on a distinct bridge with
  the current image. The API briefly goes offline and remains bound to
  127.0.0.1:8787. No pull, build, daemon restart, local proxy or routing edits.
  A restart alone would not change network attachment.
- **Disable** removes the project switch and recreates config on the original
  network. It works without an IPv6 route, including recovery when config was
  left stopped. It does not undo Docker-wide forwarding or firewall changes.

After either change, use **bash start.sh status** and wait for a fresh, Ready
publication before refreshing clients. If recreation failed, inspect status
before retrying; use **bash start.sh ipv6 disable** to restore the original
bridge. No ambiguous recreation is retried automatically.

## Safety & Failure Behavior

- Every generated profile is validated against the real `sing-box check` binary before publication.
- Windows v1 publishes usable named selectors for preselection even when no rule uses them. Group names, membership and node display names are shared metadata, not credentials; see [profile scope](v1-profiles.md#preselection-windows-forward). Unavailable optional groups are omitted; required groups remain strict.
- Mixed subscriptions: explicit excluded/unsupported protocol skips from the pinned converter (e.g. Clash SSR alongside VMess) are counted in the server log. Other conversion warnings, tool failures and empty results still fail that source. Converted nodes still pass the usual validation and health checks; converted does not mean healthy.
- If a refresh fails or a required country/selector group has zero healthy nodes, the server **refuses the broken candidate** and keeps serving the last known-good publication (marking sources `stale` in `/healthz`).
- Rotating a device API key revokes the old key immediately on the next control sync.
