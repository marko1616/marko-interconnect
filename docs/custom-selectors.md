# Custom selectors (v2 additive input)

Built-in groups are countries only. No hidden proxy/business/residential group is
synthesized for a native v2 document: leave targets.selectors empty and use a
country final target if desired. Existing v1 migration and old v2 selector objects
remain supported; explicit legacy proxy/sg definitions retain their behavior.
No automatic rewrite of private settings or user-facing names occurs on upgrade.

## Pool, country, and recursive selector expansion

```json
{
  "targets": {
    "countries": {"enabled": true, "label_format": "alpha3"},
    "selectors": {
      "residential": {
        "members": [{"expand": {"kind": "pool"}, "match": {"name_regex": "(家宽|住宅)"}}],
        "default": {"strategy": "lowest_latency"},
        "on_empty": "error"
      },
      "hk-residential": {
        "members": [{"expand": {"kind": "country", "code": "HK"}, "match": {"name_regex": "(家宽|住宅)"}}],
        "default": {"strategy": "lowest_latency"},
        "on_empty": "error"
      },
      "proxy": {
        "members": [
          {"ref": {"kind": "selector", "name": "hk-residential"}},
          {"ref": {"kind": "country", "code": "JP"}},
          {"ref": {"kind": "country", "code": "SG"}}
        ],
        "default": {"strategy": "first"},
        "on_empty": "error"
      }
    },
    "chains": {}
  }
}
```

This is a targets fragment, not a full replacement document. Retain existing
chains if used. A routing rule targeting the HK home group uses
`{"kind":"selector","name":"hk-residential"}`. Policies still determine rule
order; changing a default selector never overrides a preceding Google rule.

- `expand: {kind: pool}` selects healthy acquired subscription/manual/static nodes.
- `expand: {kind: country, code: HK}` selects healthy nodes of that country;
  Alpha2, Alpha3 and numeric inputs normalize to one identity.
- `expand: {kind: selector, name: residential}` recursively flattens that group's
  members, including referenced child groups; it does not follow their runtime choice.
- `ref` retains a selector/country as a selectable child. It never accepts `pool`
  or a name matcher. Matching a child group's label is not node filtering.
- `match.name_regex` is Python re.search on the post-rename display name, case
  sensitive unless `(?i)` is explicit. It never examines secrets or server addresses.
  Patterns are trusted operator configuration, limited to 256 characters and
  syntax-checked, NOT a guaranteed linear-time/untrusted-regex execution boundary.
- A flat group's repeated transports are deduplicated by connection identity,
  not display name. Repeated identical refs are deduplicated; overlapping groups
  deliberately keep separate refs. A named static connection is included in pool.
- Member clauses preserve declaration order; within an expansion the existing
  catalog order is used. `first` chooses the first resulting node or child group.
- `lowest_latency` chooses the lowest existing health score (currently weighted
  Google/CacheFly measurements, tie-break by catalog ID), not a new live urltest.
  It requires flat expand clauses: a referenced group's future manual selection
  has no single predictable score, so lowest_latency with ref is rejected.
- All references, including unused ones, are validated for existence and cycles.
  Empty used groups/ref targets reject candidate compilation. No cross-country
  substitution or silent direct fallback is made. Unused definitions may be empty.
- Country groups are materialized on demand by a route/ref or the legacy
  include_country_groups option. Empty required countries fail. All configured
  groups used by policy/default/other refs are emitted; unused custom definitions
  and expand-only intermediate groups are not. Pure direct devices receive no
  unrelated proxy credentials.

## Existing configuration and rollout

The old `members: {healthy_only: true, ...}` + `initial_preference` form still
works. Do not run the v1 migration again on a v2 file. Updating the source alone
adds capability; it does not redirect your Google rule until you edit the rule.
A country can now be the policy final target, e.g. `{"kind":"country","code":"HK"}`.

Server publication remains all-or-nothing: an empty required residential group
rejects the new candidate and retains the previous successful publication. This
does not make an unhealthy old node work; inspect publication failures explicitly.

## Runtime selection persistence is not a server guarantee

This change defines group membership and initial defaults. It does NOT persist
manual choices across a consuming sing-box restart. The separately deployed
singbox-local-client and Rust/native clients own core lifecycle and writable
cache storage; the server has no observation of their current choices. Do not
claim that their selection is preserved because this schema validates. No cache
path, controller or Docker volume was silently added. A changed display tag can
also change the core's identity for cached selections. Client-side state retention
remains separate unfinished work, requiring its own lifecycle/identity validation.
