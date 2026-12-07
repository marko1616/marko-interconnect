# Linux build environment; does not install drivers or deploy services.
{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  packages = [
    (pkgs.python3.withPackages (p: [ p.typer p.rich p.questionary p.jsonschema ]))
    pkgs.rustup pkgs.zig pkgs.go pkgs.stdenv.cc
  ];
}
