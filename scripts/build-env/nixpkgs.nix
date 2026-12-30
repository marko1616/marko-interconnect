# nix-shell -I nixpkgs=... also resolves its interactive bash from this pin.
let
  lock = builtins.fromJSON (builtins.readFile ./flake.lock);
  source = lock.nodes.${lock.nodes.${lock.root}.inputs.nixpkgs}.locked;
in
assert source.type == "tarball";
args: import (builtins.fetchTarball { inherit (source) url; sha256 = source.narHash; })
  (args // { config = {}; overlays = []; })
