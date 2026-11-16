# Modular/type-driven refactor verification

Base: `6856827897f6eca6b19751fb5556182c889a7d15`, the previously signed complete
repository. The original worktree and immutable archive are retained. No remote
update, push, deployment, network policy change or source-history rewrite.

## Results

| Check | Observed result |
| --- | --- |
| Python regression and architecture suite | 130 passed |
| Rust runtime/unit tests | 11 passed, including explicitly enabled real sing-box lifecycle |
| External-crate contract tests | 1 valid flow compiles; 12 forbidden flows fail with expected error codes |
| Rust format | cargo fmt --check passed |
| Rust compiler | cargo test passed without compiler warnings |
| Clippy | Not installed in the existing isolated Rust 1.85.1 toolchain; not run |
| Actual cli.py Linux release build | x86_64 musl ELF64, no PT_INTERP; version/init/no-overwrite passed |
| Actual cli.py Windows release build | PE32+ AMD64; imports inspected, no extra MinGW runtime DLL; not executed |
| Docker COPY source layout | Isolated import, health, unauthorized API and authenticated SRS bytes passed |
| Service algorithm preservation | All former service function bodies AST-equivalent; Publisher only adds dependency annotations |
| Existing server assets | direct rules, SRS and placeholder settings byte-identical after relocation |
| Skill | Global and repository copy pass quick_validate.py |

Toolchains: Rust 1.85.1, Zig 0.14.1; pinned sing-box 1.14.2 and existing converter.
The Cargo dependency lock is unchanged. Build and test logs are retained in the
owning task directory; archive hashes and final signed source commit are in the
external delivery manifest.

Compile rejection cases: raw bundle staging, starting before pending, confirming
before running, reusing a consumed state, forged verified constructors, verified
Deserialize, releasing the live store lock, skipping contract validation, replacing
the sealed verification algorithm, mutating verified contents, cloning evidence,
and releasing the checked-core capability while a revision borrows it.

Behavior tests retain invalid bundle/device/platform checks, redirect and
credential handling, exclusive locking, corrupted cache rejection, failed profile
validation preserving current selection, pending activation failure preserving the
newer candidate, Python/Rust canonicalization and real process start/stop. An
additional cross-device store check covers the identity that cannot be encoded as
a static type parameter. Status is read-only and remains usable under the live
writer lock. The server module launcher propagates health/diagnostic exit codes.

## Scope

The compiler enforces the safe public API's sequencing, opacity and ownership.
It does not prove external network truth, algorithmic complexity, host isolation,
filesystem tamper resistance, or that a surviving process serves business traffic.
Python modules use runtime validation; the strong-type language skill is not
applied to Python as a claimed compile-time guarantee.

Native Windows/TUN, Android attribution, production Docker build/daemon operation,
remote proxy chains and public TLS remain unverified. Previously established
loopback two-hop/outage/recovery behavior remains covered by the Python suite.
