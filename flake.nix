{
  description = "kessl: a post-quantum vault for passkeys and secrets, in the line of pass and passless";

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
      # One binary, `kessl`, which runs the server as `kessl server` and the bridge as
      # `kessl bridge`.
      packages = forEachSystem (system: {
        kessl = nixpkgs.legacyPackages.${system}.callPackage ./nix/package.nix { };
      });

      nixosModules.default = import ./nix/module.nix self;
    };
}
