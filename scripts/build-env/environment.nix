{ pkgs }:
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  # Keep the CI versions, not whichever Go, Zig or Lean is in nixpkgs today.
  go = pkgs.runCommand "interconn-go-1.25.0" {
    src = pkgs.fetchurl {
      url = "https://go.dev/dl/go1.25.0.linux-amd64.tar.gz";
      sha256 = "2852af0cb20a13139b3448992e69b868e50ed0f8a1e5940ee1de9e19a123b613";
    };
  } ''
    mkdir -p "$out"
    tar -xzf "$src" --strip-components=1 -C "$out"
  '';
  zig = pkgs.runCommand "interconn-zig-0.14.1" {
    nativeBuildInputs = [ pkgs.unzip ];
    src = pkgs.fetchurl {
      url = "https://files.pythonhosted.org/packages/9d/ef/494f128ea7ec3345850bbd75d2cb7b987006fb5601c37543e8fa83e5e3d4/ziglang-0.14.1-py3-none-manylinux_2_12_x86_64.manylinux2010_x86_64.musllinux_1_1_x86_64.whl";
      sha256 = "6eb9d4d759b292c83810dbee2e9e8e3fbfbf01d864e6e9811bae711fd74e1c2f";
    };
  } ''
    unzip -q "$src" 'ziglang/*'
    mkdir -p "$out/bin"
    mv ziglang "$out/ziglang"
    chmod +x "$out/ziglang/zig"
    ln -s ../ziglang/zig "$out/bin/zig"
  '';
  lean = pkgs.runCommand "interconn-lean-4.19.0" {
    nativeBuildInputs = [ pkgs.zstd pkgs.patchelf ];
    src = pkgs.fetchurl {
      url = "https://github.com/leanprover/lean4/releases/download/v4.19.0/lean-4.19.0-linux.tar.zst";
      sha256 = "6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe";
    };
  } ''
    mkdir -p "$out"
    tar --zstd -xf "$src" --strip-components=1 -C "$out"
    for exe in "$out"/bin/*; do
      if patchelf --print-interpreter "$exe" >/dev/null 2>&1; then
        patchelf --set-interpreter "$(cat ${pkgs.stdenv.cc}/nix-support/dynamic-linker)" \
          --add-rpath "${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.glibc}/lib" "$exe"
      fi
    done
  '';
  tools = with pkgs; [
    bash coreutils gnugrep gnused gawk findutils diffutils gnutar gzip xz zstd
    python313 gitMinimal rustup stdenv.cc binutils gnumake openssl curl file
  ] ++ [ go zig lean ];
in pkgs.mkShell {
  name = "interconn-engineering";
  packages = tools;
  INTERCONN_PATH = pkgs.lib.makeBinPath tools;
  RUSTUP_DIST_SERVER = "file://${import ./rust-dist.nix { inherit pkgs; }}";
  INTERCONN_CA = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
  shellHook = builtins.readFile ./activate.sh;
}
