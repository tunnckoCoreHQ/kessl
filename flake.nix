{
  description = "kessl: a vault for secrets that people host themselves";

  # nixos-26.05 has Rust 1.95.0, the oldest that builds the workspace. nixos-unstable is ahead of it.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      forEachSystem = lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      packages = forEachSystem (
        system:
        lib.genAttrs [ "kessl-server" "kessl-bridge" ] (
          crate: nixpkgs.legacyPackages.${system}.callPackage ./nix/package.nix { inherit crate; }
        )
      );

      nixosModules.default = import ./nix/module.nix self;
    };
}
