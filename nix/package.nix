{
  lib,
  rustPlatform,
  pkg-config,
  aws-lc,
  crate,
}:

rustPlatform.buildRustPackage {
  pname = crate;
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

  cargoBuildFlags = [ "--package=${crate}" ];

  # CI runs the tests.
  doCheck = false;

  meta = {
    homepage = "https://github.com/tunnckoCoreHQ/kessl";
    license = lib.licenses.agpl3Only;
    mainProgram = crate;
    platforms = lib.platforms.linux;
  };
}
