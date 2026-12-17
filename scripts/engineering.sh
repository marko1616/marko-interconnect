#!/usr/bin/env bash
# Same entrypoint on a Linux developer host and on the Actions runner.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
for tool in git python3 rustup go openssl cc curl tar; do
  command -v "$tool" >/dev/null || { echo "Missing $tool. Use Actions → Interconn → Run workflow instead." >&2; exit 1; }
done
export RUSTUP_TOOLCHAIN=1.85.1
export RUSTUP_HOME="$(rustup show home)"
if ! rustup target list --installed --toolchain 1.85.1 | grep -qx x86_64-pc-windows-gnu; then
  rustup toolchain install 1.85.1 --no-self-update --profile minimal --target x86_64-pc-windows-gnu
fi
tools="$PWD/client/target/engineering"
mkdir -p "$tools"
if ! lean --version 2>/dev/null | grep -q 'version 4\.19\.0,'; then
  command -v zstd >/dev/null || { echo "Install zstd or use Actions → Interconn."; exit 1; }
  if [[ ! -x "$tools/lean-4.19.0-linux/bin/lean" ]]; then
    curl --fail --location --retry 3 -o "$tools/lean.tar.zst" https://github.com/leanprover/lean4/releases/download/v4.19.0/lean-4.19.0-linux.tar.zst
    (cd "$tools" && echo '6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe  lean.tar.zst' | sha256sum -c - && tar --zstd -xf lean.tar.zst)
  fi
  export PATH="$tools/lean-4.19.0-linux/bin:$PATH"
fi
if [[ "$(zig version 2>/dev/null || true)" != 0.14.1 ]]; then
  if [[ ! -x "$tools/zig/ziglang/zig" ]]; then
    python3 -m venv "$tools/build-venv"
    echo 'ziglang==0.14.1 --hash=sha256:6eb9d4d759b292c83810dbee2e9e8e3fbfbf01d864e6e9811bae711fd74e1c2f' > "$tools/zig.lock"
    "$tools/build-venv/bin/python" -m pip install --only-binary=:all: --require-hashes -r "$tools/zig.lock" --target "$tools/zig"
  fi
  export PATH="$tools/zig/ziglang:$PATH"
fi
export LEAN="$(command -v lean)"
bash start.sh verify
bash start.sh build-clients --platform native
bash start.sh windows-release
if [[ -e .git ]]; then revision=$(git rev-parse --verify HEAD); else revision=$(cat .source-revision); fi
python3 scripts/verify_package.py dist/interconn-client-windows-x64.zip "$revision"
