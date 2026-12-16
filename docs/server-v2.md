# Server Configuration Guide (v2)

The server (`python -m server`) pulls HTTPS node subscriptions, probes node health with **sing-box 1.14.2**, compiles per-device routing policies, and serves profiles over HTTP on `127.0.0.1:8787` (behind your HTTPS reverse proxy).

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
   - **Proxy chains**: The [native sing-box compiler](../server/compiler.py#L178) links ordered hops with `detour`. The [Windows v1 Forward projection](../server/v1_projection.py#L113) rejects a `chain` route target with `v1_unsupported_target`.
3. **Routing (`routing`)**: Reusable match atoms (domains, suffixes, IPs/CIDRs, remote rule-sets, app/process matchers), named rules (`match.any -> route`), and ordered policies evaluated first-match with an explicit `final` target.
4. **Networks & Device Attachments (`networks` / `devices`)**: Shared WireGuard server peer definitions and per-device addresses/private keys. System WireGuard interfaces are validated independently from forward subscriptions.
5. **DNS (`dns`)**:
   - `bootstrap` resolver uses DoH over an IP literal (default `https://223.5.5.5/dns-query`, overridable via `SINGBOX_BOOTSTRAP_DOH`) so node hostnames resolve without leaking cleartext DNS.
   - Static `hosts` entries take precedence over rule DNS.
6. **Secrets (`secrets`)**: Stored in a separate private local JSON file (`0600`) referenced by key name; secrets are never exposed on public policy APIs.

## DNS privacy

If a name misses all rules, Windows may query DNS via the default route before classifying the returned IP. Rejecting that IP cannot undo the query. To prevent disclosure, supply a domain or reliable TUN process identity and reject the request before any rule can authorize resolution. Cover missing evidence and separate application DNS requests as well. See the [guard example](modules/Configuration.md) and [Windows behavior](../client/docs/irm1.md).

## Typical Workflow

```bash
python3 cli.py init      # Create private-config/settings.json
python3 cli.py render    # Validate schema & render private runtime files
python3 cli.py build     # Build Docker image with pinned sing-box 1.14.2
python3 cli.py up        # Start container (listens on 127.0.0.1:8787)
python3 cli.py status    # Check /healthz and source status
python3 cli.py logs      # Inspect container logs
```

After editing `private-config/settings.json`, run `python3 cli.py render` and wait for the next publish cycle (or restart if you changed a `startup`-only source). Always verify `/healthz` reports `"ready": true`.

## Safety & Failure Behavior

- Every generated profile is validated against the real `sing-box check` binary before publication.
- If a refresh fails or a required country/selector group has zero healthy nodes, the server **refuses the broken candidate** and keeps serving the last known-good publication (marking sources `stale` in `/healthz`).
- Rotating a device API key revokes the old key immediately on the next control sync.
