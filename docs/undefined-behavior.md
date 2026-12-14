# Known Undefined Behavior (UB) & Routing Edge Cases

This document archives known edge cases and interaction behaviors that are intentionally left unspecified or out of scope for the current routing and runtime contracts.

## UB-001: Process-Level vs. Domain-Level Routing Conflicts in Multi-Domain / Chromium-Shell Apps

- **Status**: Archived (Known UB / Out of Scope)
- **Date**: 2026-12-11
- **Affected Layers**: Server policy schema (`server/schema/config-v2.json`, `server/policy/validation.py`, `server/migration.py`) and Windows TUN process routing (`client/src/v1/policy.rs`)

### Observed Symptom

Desktop applications built on Electron, Chromium, or WebView2 (for example `ChatGPT.exe`) connect not only to their primary service domains (`openai.com`, `chatgpt.com`), but also to unrelated or shared third-party domains such as Google OAuth (`accounts.google.com`), Google web endpoints (`www.google.com`), and Chromium component updaters (`clients2.googleusercontent.com`, `update.googleapis.com`).

When a user tries to combine regional domain splits (e.g., ChatGPT on `SG`, Gemini on a non-`HK` region, general Google on `HK`) with a process-level rule targeting such an app, process-level routing and domain-level routing conflict.

### Why It Happens

1. **Strict first-match precedence**: Legacy v1 compilation (`server/migration.py`) places `application_rules` ahead of `destination_rules`, `network`, `direct`, `domestic`, `sg`, and `final`. Once a flow matches `process_name` / `process_path`, later domain rules are never evaluated for that connection.
2. **No compound AND atoms in config schema**: In `server/schema/config-v2.json`, each match atom matches a single dimension and `match.any` is purely disjunctive (OR). Although `client/src/v1/policy.rs` evaluates multiple fields conjunctively within a single `Predicate`, the server schema and `application_rules` validator intentionally do not expose compound `process_name AND domain_suffix` rules.
3. **Ingress asymmetry**: `process_name` and `process_path` are populated only on the authenticated Windows TUN capture ingress (`IngressSource::Tun`), never on the local HTTP/SOCKS5 mixed listener (`IngressSource::Mixed`). If the same application sends some requests through the local proxy and others through TUN, only the TUN flows match `application_rules`.

### Defined Contract

- Binding a process via `application_rules` routes **all TUN-captured traffic from that process** to the rule's target, overriding downstream domain rules.
- Simultaneously splitting a single multi-domain process across different regional exits based on `(process, domain)` pairs is **undefined / unsupported** in the current configuration model.

### Recommended Workaround

- **Prefer domain-based routing** (`destination_rules` / `sg` / v2 domain rules) for browsers and Electron/Chromium desktop shells:
  - Route OpenAI / ChatGPT domains (`openai.com`, `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com`) to `SG` (or another supported region).
  - Route Gemini domains (`gemini.google.com`, `aistudio.google.com`, `generativelanguage.googleapis.com`, `alkalimakersuite-pa.clients6.google.com`) to a supported region when the default proxy is `HK` (Gemini blocks Hong Kong IPs).
  - Let general Google domains (`google.com`, `accounts.google.com`, `googleusercontent.com`, `googleapis.com`) fall through to the default `proxy` group.
- **Reserve `application_rules`** for applications that genuinely require a single uniform exit across all of their connections (e.g., `cloudmusic.exe -> direct`, games, or dedicated single-backend clients).

### Revisit Criteria

Revisit only if `(process AND domain)` routing becomes a hard requirement (for example, routing `accounts.google.com` differently inside `ChatGPT.exe` vs. a browser). That would require extending `server/schema/config-v2.json`, `server/policy/validation.py`, and `server/compiler.py` to support compound match atoms and verifying behavior on both Windows v1 projections and `sing-box` native compilation.

## 2026-12-14 · ICR1 owner classification (not a change to the above contract)

[Original responses and scenarios](routing-review-icr1.md) · [Technical review and proposed boundaries](routing-contract-review.md)

- **Classified as UB by the owner:** A1 process/domain conflict, A2 conjunction, A4 IP availability, B2 address retention after reclassification, B4 explicit bootstrap override, C2 real IP vs sniffed name, C5 stale unmapped Fake-IP.
- **Not UB:** B1, B3, C1, C4, D1, D2, D3. **Undecided:** A3, B5, C3, D4.
- UB-001 originally groups A1–A3. The vote on A3 is still open. A4 is related but distinct. This index preserves the votes; it does not declare first-match, OR, or a particular failure reply unspecified. No new UB IDs or product guarantees were ratified by this review.
