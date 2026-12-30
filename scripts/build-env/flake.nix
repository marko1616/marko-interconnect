{
  description = "Interconn Linux x86-64 verification and cross-build shell";
  inputs.nixpkgs.url = "tarball+https://releases.nixos.org/nixpkgs/nixpkgs-27.05pre1154723.6c59ec34264d/nixexprs.tar.xz";
  outputs = { self, nixpkgs }:
    let
      pkgs = import nixpkgs { system = "x86_64-linux"; config = {}; overlays = []; };
      env = import ./environment.nix { inherit pkgs; };
    in {
      devShells.x86_64-linux.default = env;
    };
}
