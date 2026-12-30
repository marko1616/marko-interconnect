#!/usr/bin/env bash
# Run from either project Nix shell. For the full gate use scripts/engineering.sh.
set -euo pipefail
cd -- "$(dirname -- "$0")/../.."
: "${INTERCONN_ENV:?Enter the project Nix shell first}"
: "${RUSTUP_DIST_SERVER:?Missing pinned Rust distribution}"
trap 'echo "Interconn probe failed at line $LINENO: $BASH_COMMAND" >&2' ERR
test -s "$SSL_CERT_FILE"
for tool in git python3 rustup cc go zig lean openssl curl zstd; do
  command -v "$tool"
done
[[ $(go env GOVERSION) == go1.25.0 ]]
[[ $(zig version) == 0.14.1 ]]
[[ $(lean --version) == *'version 4.19.0,'* ]]
targets=(x86_64-pc-windows-gnu x86_64-unknown-linux-musl)
installed=$(rustup target list --installed --toolchain "$RUSTUP_TOOLCHAIN" 2>/dev/null || :)
for target in "${targets[@]}"; do
  if ! grep -qx "$target" <<< "$installed"; then
    rustup toolchain install "$RUSTUP_TOOLCHAIN" --no-self-update --profile minimal \
      --target "${targets[0]},${targets[1]}"
    break
  fi
done
installed=$(rustup target list --installed)
printf '%s\n' "$installed"
for target in "${targets[@]}"; do grep -qx "$target" <<< "$installed"; done
[[ $(rustc --version) == 'rustc 1.85.1 '* ]]
bash start.sh check-lean --audit
(cd client/capture && go test -count=1 -mod=readonly -tags with_gvisor -run '^TestPacketTCPRelay$' -v .) \
  | awk '{print} /^--- PASS: TestPacketTCPRelay / {ok=1} END {exit !ok}'
cargo test --locked --manifest-path client/Cargo.toml --test type_contracts \
  | awk '{print} /public_contract_allows_valid_flow_and_rejects_illegal_operations ... ok/ {ok=1} END {exit !ok}'
echo 'Interconn toolchain probe passed.'
