# A minimal rustup distribution for the project's Linux builder. rustup still
# verifies and installs the components; it never writes to the Nix store.
{ pkgs }:
let
  release = "2025-03-18";
  manifest = "channel-rust-1.85.1.toml";
  components = {
    "cargo-1.85.1-x86_64-unknown-linux-gnu.tar.xz" = "7373132c13e394755d15f01bda4374af59b4daef01b12a83cb3df3f3be38e289";
    "rustc-1.85.1-x86_64-unknown-linux-gnu.tar.xz" = "92a5c532b9e87912190128704e0d65825912e3b08a6ee9203c4068d6d1df62c4";
    "rust-std-1.85.1-x86_64-unknown-linux-gnu.tar.xz" = "0aaeffba85359503f874315cd08e0ae8490275d14b41470d36d4fa57fd085916";
    "rust-std-1.85.1-x86_64-unknown-linux-musl.tar.xz" = "a2a99b60e86214a836e53396f3a0716a48724902b9dd8c69f146897efc76691e";
    "rust-std-1.85.1-x86_64-pc-windows-gnu.tar.xz" = "ed4b5a41a7c992bb7c8e997f7669c1d0997f25d9ca41eb113d6d9dfb11ddecae";
  };
  fetch = path: sha256: pkgs.fetchurl {
    url = "https://static.rust-lang.org/dist/${path}";
    inherit sha256;
  };
  channel = fetch manifest "1e7dae690cd12e27405a97e64704917489a27c650201bf47780a936055d67909";
in pkgs.runCommand "interconn-rust-dist-1.85.1" {} ''
  mkdir -p "$out/dist/${release}"
  cd "$out/dist"
  ln -s ${channel} ${manifest}
  sha256sum ${manifest} > ${manifest}.sha256
  ${pkgs.lib.concatStringsSep "\n" (pkgs.lib.mapAttrsToList (name: hash:
    "ln -s ${fetch "${release}/${name}" hash} ${release}/${name}"
  ) components)}
''
