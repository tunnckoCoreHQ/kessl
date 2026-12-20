{
  lib,
  rustPlatform,
  pkg-config,
  aws-lc,
  program,
  crate,
}:

rustPlatform.buildRustPackage {
  pname = program;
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
    "--package=${crate}"
    "--bins"
  ];

  # CI runs the tests.
  doCheck = false;

  meta = {
    homepage = "https://github.com/tunnckoCoreHQ/kessl";
    license = lib.licenses.agpl3Only;
    mainProgram = program;
    platforms = lib.platforms.linux;
  };
}
