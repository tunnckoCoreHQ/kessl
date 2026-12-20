# WebAssembly

The server on Cloudflare Workers is the server library built for `wasm32-unknown-unknown`. This page says what compiles for that target, why each manifest has the shape it has, and what does not work yet.

## What compiles

The modules `vault`, `settings`, and `api` of `kessl-core`, the module `passkey` of `kessl-fido`, and the library of `kessl-server` with the Worker compile for this target. The job `wasm` of [[.depot/workflows/ci.yml]] checks them.

No test of CI runs on this target. The test in [[crates/kessl-server/tests/worker.rs]] builds the Worker and runs it on the local Workers runtime, and it has `#[ignore]`, because it needs `wrangler` and `worker-build`.

The code of the Worker compiles only for this target, so the job `check` does not see it. The job `wasm` runs clippy on it, with and without the feature `passkey`, because the user who deploys a Worker picks it in the build command of [[crates/kessl-server/wrangler.toml]].

## Why the manifests look this way

Each part below keeps a crate from the build for this target, or adds the one piece that this target lacks.

- The manifest of `kessl-server` has a table of dependencies for every target, one for the targets that are not `wasm32`, and one for `wasm32`. The features `net` and `signal` of `tokio` need `mio`, which does not build here.
- The feature `std` of `soft-fido2-ctap` reads the system clock, which panics here. So the manifest of `kessl-fido` turns it on only for the other targets, where it also gives `mlock` for the key bytes.
- The crate `getrandom` takes its random bytes from the Web Crypto API through its feature `wasm_js`.
- The feature `aws` of `object_store` brings `aws-lc-rs`, which does not build here. So the feature `s3` of `kessl-core` adds it only for the other targets.
- The tool `worker-build` makes a Worker only from a `cdylib`, so the server library has the crate types `cdylib` and `rlib` on every target. See [[0022-the-worker-is-the-server-crate-built-for-webassembly]].

## The storage on this target

The crate `object_store` has no local folder on `wasm32`, so `file://` is no storage here. The Worker brings its own storage on R2.

The vault writes a file only when the storage still holds the file that it read. So [[crates/kessl-server/src/cloudflare/storage.rs#R2Storage]] gives both puts with the conditions of R2: `etagDoesNotMatch: "*"` and `etagMatches`. See [[storage#Two writers]].

## What does not work yet

A storage with the S3 API compiles here, but it cannot sign a request. The crate `object_store` signs with `aws-lc-rs` or `ring`, and neither is on for this target.

A server here must give a `CryptoProvider` to the S3 builder of `object_store`, and `storage_from_url` has no argument for one. The CLI and the module `client` run on the machine of a person, so nothing builds them for this target.
