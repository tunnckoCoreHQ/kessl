# WebAssembly

This page says which crates compile for the target `wasm32-unknown-unknown` today, and which do not yet. The reason is a server on Cloudflare Workers, where only the storage, the key protection, the clock, and the startup change. This page is not a design of that server. The rule is that no crate blocks it.

## What compiles

The crate `kessl-core` and the library of `kessl-server` compile for `wasm32-unknown-unknown`. On this target `kessl-core` has its modules `vault` and `settings`, and it compiles with and without the cargo feature `s3`. On this target, the library of the server also holds the Worker, in `src/cloudflare.rs`. The job `wasm` in `.depot/workflows/ci.yml` runs these checks:

```sh
cargo check -p kessl-core --target wasm32-unknown-unknown
cargo check -p kessl-core --target wasm32-unknown-unknown --features s3
cargo clippy -p kessl-server --lib --target wasm32-unknown-unknown -- -D warnings
```

The module `settings` gives the names of the settings and the order of the places that give a value, so a server on this target takes each setting from the variable of the same name. Its file `src/settings/machine.rs`, with the settings of a Linux machine, builds only for Unix. See [settings.md](settings.md).

Two parts of `crates/kessl-core/Cargo.toml` make the module `vault` compile:

- On this target, `getrandom` has the feature `wasm_js`, so the random bytes come from the Web Crypto API.
- The feature `s3` turns on `aws-base` and `reqwest` of `object_store` on every target. A second entry of `object_store`, for every target that is not `wasm32`, adds the feature `aws`. That feature brings `aws-lc-rs`, which does not build for this target. On Linux, the feature `s3` gives the same features of `object_store` as `aws` alone.

Four parts of `crates/kessl-server` make the server library fit this target:

- The manifest has three tables of dependencies. The main table holds what the library needs on every target: `axum` with only its features `json` and `query`, `tokio` with only its feature `sync`, `soft-fido2-ctap` without its feature `std`, and `object_store` with no default feature, for the files of the paired clients. The table for every target that is not `wasm32` adds what the binary needs: the features `http1` and `tokio` of `axum`, the features `macros`, `net`, `rt-multi-thread`, and `signal` of `tokio`, the feature `std` of `soft-fido2-ctap`, and the crates `clap`, `qrcode`, `rpassword`, and `url`. The features `net` and `signal` of `tokio` need `mio`, which does not build for this target. The table for `wasm32` adds what the Worker needs: `worker` with its feature `http`, `async-trait`, `bytes`, `chrono`, and `tower-service`.
- The library reads no clock. On this target the system clock of Rust panics. The host gives a `Clock` to `Server::new`, and the security key takes the time of each request from its caller. See [architecture.md](architecture.md).
- With its feature `std`, `soft-fido2-ctap` reads the system clock for the creation time of a new passkey. So that feature is on only for the targets that are not `wasm32`, where it also gives `mlock` for the key bytes. On every target, the function `write_credential` in `crates/kessl-server/src/passkey.rs` sets the creation time from the time of the request.
- The tool `worker-build` makes the Worker from a `cdylib`, so the library has the crate types `cdylib` and `rlib`, also on Linux. [ADR-0022](adr/0022-the-worker-is-the-server-crate-built-for-webassembly.md) says why the Worker is in this crate.

The check of the server has `--lib`, because the binary `kessl-server` is the startup on a Linux machine and does not compile for this target. The code of the Worker compiles only for this target, so the job `check` does not see it, and the job `wasm` runs clippy on the library of the server. The checks prove that the crates compile. No test of CI runs on this target. The test of the Worker builds it and runs it on the local Workers runtime, and it has `#[ignore]`. See [workers.md](workers.md).

## The storage on this target

| URL | On `wasm32-unknown-unknown` |
|-----|-----------------------------|
| `memory:///` | Compiles |
| `s3://bucket/folder` | Compiles with the feature `s3`. The HTTP calls go through `reqwest`, which uses `fetch` on this target. |
| `file:///folder` | Not a storage. `object_store` has no local folder on `wasm32`, and `storage_from_url` gives `Error::Storage`. |

A storage of a server on this target must take a put with `PutMode::Create` and with `PutMode::Update`, and it must give a tag or a version for each file, because the vault writes a file only when the storage still holds the file that it read. The storage of the Worker, `R2Storage` in `crates/kessl-server/src/cloudflare/storage.rs`, gives both puts with the conditions of R2: `etagDoesNotMatch: "*"` and `etagMatches`.

## What does not work yet

- **Signed requests to the S3 API.** `object_store` signs each request with a `CryptoProvider`. The two that it has are `aws-lc-rs` and `ring`, and neither is on for this target. Without one, `object_store` gives the error `NotSupported` when it signs. A server on this target must give a `CryptoProvider` to the S3 builder of `object_store`, and `storage_from_url` has no argument for it.
- **The crate `kessl-cli`, and the module `client` of `kessl-core`.** They run on the machine of a person. The module `client` builds only for Unix, so `kessl-core` leaves it out on this target, and nothing checks `kessl-cli` on this target.
