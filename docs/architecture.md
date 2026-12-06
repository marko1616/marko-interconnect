# Architecture and typed client protocol

## Ownership

```text
cli.py                       thin project-manager entrypoint
management/                  local menu, Docker runner, private settings, client builds
server/                      Python service package (python -m server)
  contracts.py               dependency-port signatures and Invalid
  settings.py, configuration.py closed v2 boundary, v1 normalization, resource binding
  legacy.py, migration.py     input compatibility only; one runtime model
  sources.py, subscriptions.py source cache, fetch clocks, acquisition/provenance
  catalog.py                 classification, identity and health selection
  compiler.py                single pure PolicyIR -> core artifact lowering
  selector_graph.py          validated acyclic selector expansion and references
  model.py, publication.py    immutable values, validation evidence, control and disk
  explain.py, projection.py   same-IR explanation and bounded request options
  publisher.py               orchestration only
  http_api.py, runtime.py     request handling and process composition
  data/, templates/, tests/  server-owned assets, placeholders and regression suite
client/                      independent Rust crate
  src/contracts/             types, states, restrictive traits and CLI schema only
  src/implementation/        concrete impls, filesystem, network and core process
  src/application.rs         orchestration over the opaque contract APIs
  src/cli.rs, src/main.rs     presentation and thin executable entrypoint
  tests/ui/                  external-crate allowed/forbidden API examples
skills/type-driven-development/  portable copy of the persistent engineering skill
```

Contracts and implementations are **different files**. Trait declarations have no
default method bodies; implementation files do not declare restrictive traits.
`contracts/mod.rs` mounts the implementation subtree as a private child module so
only the trusted constructor implementations can access `pub(super)` representations.
The physical `implementation/` files remain separate from `contracts/` files.
Application/CLI modules are outside this private boundary: there is no public
state cast, proof constructor, mutable DTO view, deserializer or Clone for evidence.

The server has explicit module imports and an acyclic dependency graph; it does
not recreate the old `service.py` as a wildcard re-export or dynamic facade.
Python Protocols describe injectable ports only, not compile-time capability proofs.
No language rewrite or static typestate guarantee is claimed for the Python server.

## Type-directed verification algorithm

```mermaid
flowchart LR
  DTO[Untrusted BundleDocument] --> R[Bundle Received]
  R -->|check_contract| C[Bundle ContractChecked]
  C -->|canonicalize| J[Opaque CanonicalBundle]
  J -->|verify_digest| V[Bundle Verified]
```

`BundleVerification` defines stage signatures and an associated canonical
representation. Its implementation set is sealed. `CanonicalJsonSha256` implements
those signatures in `implementation/bundle.rs`; the public `verify` operation
owns the composition order. The canonical intermediate binds the same checked
bundle to its bytes. External callers cannot substitute an unchecked algorithm,
construct intermediate evidence, mutate a verified payload or deserialize it.

The compiler enforces structure and admissible operations, **not** the mathematical
correctness of SHA-256, semantic truth of server data, or arbitrary external I/O.
Platform/device/scope/revision equality is established by runtime validation;
canonicalization compatibility is tested against a real Python-generated fixture.
The revision is an integrity digest, not a server signature or anti-rollback grant.

## Activation protocol

| Input capability | Operation | Output capability | Effect |
| --- | --- | --- | --- |
| Validated Settings | LockedStore::acquire | LockedStore | Own exclusive file lock |
| Validated Settings | CheckedCore::inspect | CheckedCore | Verify pinned version |
| LockedStore + CheckedCore + Bundle Verified | Prepare::stage | Revision Staged | Core-check bytes, persist candidate |
| Revision Staged | Arm::arm (consumes self) | Revision Pending | Persist pending record |
| Revision Pending | Start::start (consumes self) | Revision Running | Spawn and check startup survival |
| Revision Running | Confirm::confirm (consumes self) | Revision Active | Select current pointer, clear pending |
| Revision Active | stop (consumes self) | unit | RAII kill/wait |
| Revision Staged | SelectWithoutStart | SelectedRevision | Sync-only selection; never an active-process claim |

`Revision` borrows the locked store and checked core, so neither guard can be
released while its revision is live. Running/Active states own a process handle;
Staged/Pending do not carry `Option<Child>` or a boolean pretending to be running.
Consumed states cannot be reused. Revocation is a `ClientError` variant, not an
error-message comparison. Read-only status remains available while a writer runs.

A new pending record is written **before** the old active core is stopped. Failed
startup leaves that pending record, and offline restart revalidates it instead of
silently selecting an older policy. Failed staging leaves the old selection intact.
The same safe public API is used by the real CLI, not only by demonstration tests.

## Boundaries and compatibility

- HTTP routes, bundle version/revision hashing and private-config/runtime/state paths remain.
  Server configuration v2 is new; v1 normalizes at input. See [v2 migration and limits](server-v2.md).
- Internal Python imports move to `server.*`; old root `service.py` and
  `application_policy.py` are intentionally removed. Start with `python -m server`.
- Container COPY/health/diagnose paths and template/data references use the new layout.
- Disk/executable tampering after validation, OS permissions, network failure and
  process liveness require runtime checks; types are not a sandbox or host kill switch.
- A surviving core process is not proof of an end-to-end business connection.
- Native Windows/TUN and Android attribution remain separate unverified gates.

## Validation entrypoints

Python discovery from the repository root finds `server/tests/` and
`management/tests/`. Cargo tests include a separate-crate compile harness:
one allowed flow plus twelve forbidden cases, with expected Rust error codes.
Missing imports/dependencies do not count as successful negative tests.
The explicitly enabled real-core test exercises the typed activation chain and
observes its listener appearing and disappearing. See [verification](refactor-verification.md).
