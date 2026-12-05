# Server v2: one policy pipeline, explicit resources

This implementation supersedes the earlier **proposal** diagrams. It keeps Python
and the pinned sing-box **1.14.2**, not a language rewrite. The Rust bundle wire
version remains **1**. No deployed settings or server were changed by this patch.

- [Offline class/interface atlas](server-v2.html)
- [Executable JSON Schema](../server/schema/config-v2.json)
- [Four-device example](examples/v2/settings.example.json)
- [Synthetic secrets for that example](examples/v2/secrets.example.json)

The example is NOT a deployment template: all tokens and WireGuard private keys
are public synthetic test values. Replace them locally; never reuse these keys.

## Minimal configuration vocabulary

1. **Catalog** owns subscriptions, named static connections, source transforms and
   one health policy. Subscription transport names do not determine route targets.
2. **Targets** are selectors, countries and ordered proxy chains. Selection is a
   query over healthy catalog records; country identity is Alpha2/`ukn`, display is
   Alpha2/Alpha3/numeric (Alpha3 default in migration). No runtime HK/SG classifier.
3. **Routing** has reusable match resources, named rules, and ordered policies.
   A rule is `match.any -> route`; each atom/value list is OR. Policies are first
   match, with an explicit final target. Mandatory chain rules must precede normal
   rules; validation rejects a contradictory order rather than secretly sorting v2.
4. **Networks** describe shared peer/routes; **device attachments** own distinct
   addresses/private keys/system interface choices. A device selects one policy,
   ingress and credential. No repeated service-type dispatcher.
5. **DNS** supplies bootstrap/upstream and hosts. Rule DNS follows its route, unless
   an explicit direct/bootstrap rule applies. Local hosts remain authoritative.
6. **Secrets** are references to one private local JSON file; credentials are never
   embedded in the public policy API. Configured protocol-specific transport
   options are delegated to the real core, not presented as a complete core schema.

`devices.*.variants` explicitly names the six legacy URL contracts. Migration
creates the applicable variants; a new v2 configuration can omit them. An omitted
variant returns 409, never silently removes a mandatory policy or adds capability.
The canonical `/api/config` and `/api/client-bundle` use the device's primary policy.

## Owners and interfaces

| Owner/value | Input -> output | State/side effects |
|---|---|---|
| `load_model` / `normalize` | private files / DTO -> `ConfigModel` | closed Schema, refs, finite JSON, ownership checks; no subscriptions |
| `migrate_document` | v1 DTO -> (v2 DTO, secret map) | pure one-way conversion; v1 validator only at input |
| `bind_devices` | `ConfigModel` -> tuple `DevicePlan` | explicit per-device/variant capabilities, expanded match refs |
| `SourceAdapters` | model -> nodes + provenance + statics + reports | independent startup/poll clocks; durable private raw-source cache |
| `CatalogService` | acquired nodes -> `CatalogSnapshot` | identity dedup, classification, rename, bounded positive/negative health cache |
| `compile_artifact` | plan + same-version catalog -> `Artifact` | pure profile + public policy + PolicyIR JSON bytes; no I/O |
| `CoreValidator` | `DraftBatch` -> private `_Validated` | checks every variant against the real core; issuer-bound evidence |
| `ControlState` | evidence + current model -> `PublishedGeneration` | one lock for auth, plans, publication and response commit |
| `SnapshotStore` | generation <-> private version-6 disk DTO | checksum + atomic replacement; restore must revalidate, not trust flags |
| `Publisher` | owners -> complete candidate transaction | one refresh mutex; no route/classification implementation |
| HTTP handler | current auth + artifact -> response | lookup, bounded mixed-inbound/foreign-URL projection, revision hash |
| `decision` | saved PolicyIR + partial context -> matched/default/unknown | no separately reordered legacy rule engine |
| management migration | preview digest + confirmation -> backup + private files | secrets first, settings atomic last; never starts/restarts services |

Immutable values hold JSON **bytes**, not frozen dataclasses around mutable dicts.
Their accessor methods return fresh values. Per-device contracts include policy,
DNS, target definitions, attachment bindings and variant ingress, but not API keys.
Key rotation can revoke the old key immediately on the next accepted control sync
without rebuilding unchanged artifacts. Policy changes block the stale device
artifact with 503 until a successful whole-batch publication.

## Runtime semantics and limits

- Candidate catalog expires before publication. Probe timeout/interval and node
  identity bind health cache entries. Failed probes are negatively cached. Both
  Google and verified CacheFly measurements are required; score is 60/40 as before.
- Acquisition retains source provenance. Catalog deduplicates identical connection
  identities; aliases claiming different countries become `ukn`. This intentionally
  replaces the old alias-as-distinct-node behavior. Static named targets retain
  their explicit binding even if transport identity matches a subscription node.
- Empty required country/selector/chain resources fail closed. There is no fallback
  from a required country to the general pool. Selector preferences choose initial
  selection; they are not a separate failover/routing engine.
- A selector's optional country subgroups cannot broaden its filtered member set.
- Remote geographic resources have explicit `download_via`; migration preserves
  proxy downloads even when the whitelist final target is direct. A builtin
  `direct-v1` reference replaces the implicit render-time builtin direct merge.
- System WireGuard uses the containing network prefix for return routing and
  excludes those routes from TUN capture; userspace keeps host-prefix identity.
  Migration preserves IPv6-only peer resolution; new peers can choose strategy.
- API listen/port/user/password options remain paired/bounded IP/port inputs.
  Projection does not accept arbitrary profile overrides or rebuild route rules.
- Explanation evaluates supported exact/domain/suffix/IP atoms. Missing earlier
  context, remote rule sets and regex (Python is not core RE2) yield **unknown**,
  not a fabricated exact decision. Actual core process attribution is authoritative.
- Last-known-good publication is retained on source/check/storage failure and may
  remain available beyond probe freshness. `ready` means a generation exists, not
  that every current device is ready or that endpoints are still healthy. `stale`
  signals a refresh failure; it is NOT an expiry lease or a host kill switch.
- A startup source is fetched at most once per process; cached source data can be
  reused indefinitely but is core-checked and health-probed again. No source TTL
  was added that could silently remove a startup-only feed after restart.

## Migration and recovery (interactive)

Open the existing project manager and choose **Preview/migrate private settings to
v2**. It reports counts without credentials; the second confirmation shows the
exact target and effects. Stop other settings writers before confirming.

Apply writes an exact-byte private v1 backup and a uniquely named 0600 secret file,
then atomically replaces settings. It validates the result. A second run is a no-op.
A stale preview aborts. A crash before settings replacement leaves the original
usable plus recovery files; after replacement, settings already references a
persisted secret file. Recovery files are retained, never silently deleted.

Review the new local settings, then use **Render -> Build -> Start**. V2 render
writes a fresh runtime secret file before swapping runtime settings and preserves
unrelated `.env` entries. Old runtime secret files are recovery material, not
implicitly pruned. Deployment still uses the existing probe-first Docker runner.

Rollback: stop competing writers, restore the exact-byte backup with your editor/
file manager, then Render/Build/Start the intended signed version. Keep the secret
and backup files until recovery is confirmed. v1 remains an accepted input to v2.
Old focused country/sg-business/wg0 migration scripts are explicitly v1-only; do
not run them on v2. The existing placeholder initializer is a legacy onboarding
entry: fill it locally and migrate, or author v2 using the supplied Schema/example.

### Guarantees that are NOT claimed

Python module-private evidence is not a sandbox against malicious in-process code.
SHA-256 checksums/revisions detect corruption; they are not authenticated signatures
of runtime data. Filesystem writers outside this process do not participate in its
lock: preview CAS detects stale bytes, but ordinary rename cannot atomically compare
against an uncooperative external writer. Stop writers for migration/render.
The API gate linearizes **accepted** config updates, not arbitrary disk writes.
Disk ownership, OS trust, correct core behavior and deployment-side permissions
remain external assumptions. Live Windows/WireGuard/TUN routing and actual remote
subscription reachability need deployment-side acceptance; local checks do not
claim those paths were exercised.

## Old code and tests

The old `profiles.py`, `selection.py`, policy compiler and ordering engine are no
longer production modules. Their frozen versions live under `server/tests/reference`
as a differential-test oracle, excluded from the Docker context. Input validation
for v1 lives in `legacy.py`; this is not a second runtime compiler. Existing tests
are retained, owner-specific injections updated, and new v2/transaction tests added.
The genuine loopback process/two-hop/failure/recovery test runs the **new** compiler.

The earlier design atlas remains historical; the implementation intentionally uses
fewer concrete values/owners rather than manufacturing every illustrative class.
The current atlas lists actual classes, recorded fields, and callable signatures.

A storage failure **before** atomic replacement preserves the old disk snapshot.
Failure after replacement but before directory fsync acknowledgement can leave the
new, already validated candidate on disk while in-memory selection stays old;
restart checks it again. This is an uncertain durability outcome, not an attempted
blind rollback over newer data. Neither state authorizes a stale policy for a
changed current device contract.
