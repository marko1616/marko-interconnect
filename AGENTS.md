# Project instructions

For Rust, Haskell, and other languages with powerful static type systems, read [type-driven-development](skills/type-driven-development/SKILL.md). This rule does not apply to the Python server.

Remove verified dead code, tests and documentation, including their stale references. Before removal, trace entry points, public contracts, platform/feature gates and dynamic registrations. Move live assertions onto production paths; do not keep a second implementation solely to make tests pass. Preserve still-applicable requirements and regression cases. Check discovery, builds and both positive and negative cases after cleanup.

Project structure and contract guarantees: [architecture](docs/architecture.md).

Before changing configuration delivery, routing, or managed DNS/connection effects, read the [IRM-1 contracts and review requirements](docs/modules/README.md). For Windows, check the [implementation mapping and known gaps](client/docs/irm1.md). Review changes to formalized behavior against both Markdown and Lean before merging.
