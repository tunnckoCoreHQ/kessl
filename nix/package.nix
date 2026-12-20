{
  lib,
  rustPlatform,
  pkg-config,
  aws-lc,
}:

rustPlatform.buildRustPackage {
  pname = "kessl";
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  # The cargo hook of nixpkgs makes the crate `aws-lc-sys` link the AWS-LC of nixpkgs.
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ aws-lc ];

  # Only the binary: the library of the server is also a `cdylib` for the Worker, and the install
  # step would copy that shared library into `lib/`.
  cargoBuildFlags = [
    "--package=kessl-cli"
    "--bins"
  ];
  # The command `kessl server` with the passkey logic, and the command `kessl bridge`, as in a
  # release.
  buildFeatures = [
    "server"
    "passkey"
    "bridge"
  ];

  # CI runs the tests.
  doCheck = false;

  meta = {
    homepage = "https://github.com/tunnckoCoreHQ/kessl";
    # The features `passkey` and `bridge` link soft-fido2, so the binary is under the AGPL 3.0 as
    # a whole. The crates without them are under the Apache License 2.0. See ADR-0026.
    license = lib.licenses.agpl3Only;
    mainProgram = "kessl";
    platforms = lib.platforms.linux;
  };
}
