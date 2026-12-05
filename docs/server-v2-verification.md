# Server v2 acceptance — 2026-12-05

## Baseline

Source: `e0fbbab6e1d2487bc1e54c9722f030e61ee6b748` (latest country/migration/exporter delivery).
GitHub main rechecked: `accf79dbe59837a335c7c4588ea3d9a9cffd935d`.
Required a758163 sg-business migration and e0fbbab exporter remain in ancestry.
No private-config, credentials, production subscriptions, remote push or deployment
was used. Canonical checkout's unrelated core dumps and prior artifacts were left alone.

## Executed

- Python discovery: **219 passed** (168 server, 51 management), no skips.
- JSON Schema validated; synthetic four-device v1/v2 compilation byte equality,
  shared policies/networks and 25 device/variant plans checked by actual sing-box **1.14.2**.
- Closed input, invalid/cyclic references, capability/mandatory ordering, finite
  JSON, key/path/symlink rejection and immutable accessor tests.
- Candidate rejection, config-version race, expired health evidence, issuer mismatch,
  persistence failure, restore revalidation, source/probe clock separation.
- Migration preview/no-write, stale-preview refusal, exact-byte backup, partial-write
  recovery material, repeat no-op, backup rollback and secret-first runtime render.
- Real loopback HTTP delivery, API key revocation via changed v2 secret file,
  stale-contract refusal, all compatibility URLs and bounded inbound options.
- Genuine sing-box process routing through two local HTTP proxies: forced chain,
  entry failure with no direct fallback, then recovery — **new compiler** path.
- Rust: **10 unit tests passed**, one contract harness passed (allowed external
  flow and 12 forbidden examples), separately enabled real-core
  `real_core_stage_activate_supervise_stop` passed. Rust source unchanged.
- Container COPY reconstruction: **36 runtime files**, without test oracle;
  imports, synthetic publication, health/config/client-bundle/rule HTTP endpoints
  passed with real core validation. Docker daemon/image build unavailable.
- Offline HTML: **19 classes / 71 module-level functions**, 10 nodes, 10 data
  interfaces, Schema and four-device example. Chromium hover/focus/search,
  desktop 1500px and mobile 390px, no JS errors or external requests; screenshots
  inspected with fonts loaded. Requester's chat frame was not observed.
- New/rewritten modules: Ruff F checks and formatter; Git diff whitespace check.
- Project CLI help parser exercised. Existing Docker privilege tests retained;
  no real sudo authentication or actual Docker mutation performed.

## Interpretation

Frozen v1 test oracle coverage is intentionally separate from new runtime evidence;
the Docker allowlist excludes `server/tests`. Transport/probe tests use synthetic
local feeds, never the user's subscriptions. Mocked health results isolate compiler
and transaction tests; they do not prove real-world endpoint health.

Not verified: native Windows process/TUN/WireGuard behavior, real overlay peer
traffic, production subscriptions, public TLS/tunnel path, actual Docker build and
service rollout. Bundle verify/fetch/fast-forward and archive extraction results
are recorded in the delivery manifest after the signed source commit is created.
