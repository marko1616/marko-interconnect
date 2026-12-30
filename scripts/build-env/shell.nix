{ pkgs ? import ./nixpkgs.nix {} }:
import ./environment.nix { inherit pkgs; }
