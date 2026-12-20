# WebAssembly

This page says which crates compile for the target `wasm32-unknown-unknown`, and which do not yet. The reason is the server on Cloudflare Workers.

On that host only the storage, the key protection, the clock, and the startup change. The rule is that no code the server needs blocks it. The page [[architecture#The server on Cloudflare Workers]] gives the Worker.

## What compiles

The crate `kessl-core`, without its module `client`, and the library of `kessl-server`, with the Worker, compile for `wasm32-unknown-unknown`. The job `wasm` of CI checks both.

On this target `kessl-core` has its modules `vault` and `settings`, and it compiles with and without the cargo feature `s3`. The job `wasm` in [[.depot/workflows/ci.yml]] runs these checks:

```sh
cargo check -p kessl-core --target wasm32-unknown-unknown
cargo check -p kessl-core --target wasm32-unknown-unknown --features s3
cargo clippy -p kessl-server --lib --target wasm32-unknown-unknown -- -D warnings
cargo clippy -p kessl-server --lib --target wasm32-unknown-unknown --features passkey -- -D warnings
```

The module `settings` gives the names of the settings and the order of the places that give a value, so a server on this target takes each setting from the variable of the same name. Its file [[crates/kessl-core/src/settings/machine.rs]], with the settings of a Linux machine, builds only for Unix. See [[docs/settings.md]].

The check of the server has `--lib`, because its tests run on the machine and do not compile for this target. It runs with and without the feature `passkey`, because the Worker of `wrangler.toml` has the passkey logic. The code of the Worker compiles only for this target, so the job `check` does not see it, and the job `wasm` runs clippy on the library of the server. The checks prove that the crates compile. No test of CI runs on this target: the test of the Worker builds it and runs it on the local Workers runtime, and it has `#[ignore]`.

### The module vault

Two parts of [[crates/kessl-core/Cargo.toml]] make the module `vault` compile: the source of random bytes, and the features of `object_store`.

- On this target, `getrandom` has the feature `wasm_js`, so the random bytes come from the Web Crypto API.
- The feature `s3` turns on `aws-base` and `reqwest` of `object_store` on every target. A second entry of `object_store`, for every target that is not `wasm32`, adds the feature `aws`. That feature brings `aws-lc-rs`, which does not build for this target. On Linux, the feature `s3` gives the same features of `object_store` as `aws` alone.

### The server library

Four parts of [[crates/kessl-server/Cargo.toml]], [[crates/kessl-fido/Cargo.toml]], and their code make the server library fit this target: the tables of dependencies, no clock of its own, `soft-fido2-ctap` without `std`, and the crate types.

- The manifest has three tables of dependencies. The main table holds what the library needs on every target: `axum` with only its features `json` and `query`, `tokio` with only its feature `sync`, `kessl-fido` with the feature `passkey`, and `object_store` with no default feature, for the files of the paired clients. The table for every target that is not `wasm32` adds what the pieces of a Linux machine need: the features `http1` and `tokio` of `axum`, the features `macros`, `net`, `process`, `rt-multi-thread`, and `signal` of `tokio`, and `percent-encoding`. The features `net` and `signal` of `tokio` need `mio`, which does not build for this target. The table for `wasm32` adds what the Worker needs: `worker` with its feature `http`, `async-trait`, `bytes`, `chrono`, and `tower-service`.
- The library reads no clock. On this target the system clock of Rust panics. The host gives a `Clock` to `Server::new`, and the security key takes the time of each request from its caller. See [[architecture#Key abstractions#The clock]].
- With its feature `std`, `soft-fido2-ctap` reads the system clock for the creation time of a new passkey. So the manifest of `kessl-fido` turns that feature on only for the targets that are not `wasm32`, where it also gives `mlock` for the key bytes. On every target, the function `write_credential` in [[crates/kessl-fido/src/passkey.rs]] sets the creation time from the time of the request.
- The tool `worker-build` makes the Worker from a `cdylib`, so the library has the crate types `cdylib` and `rlib`, also on Linux. See [[0022-the-worker-is-the-server-crate-built-for-webassembly]].

## The storage on this target

A storage URL works on this target only when `object_store` has that storage there. The Worker brings its own storage on R2.

| URL | On `wasm32-unknown-unknown` |
|-----|-----------------------------|
| `memory:///` | Compiles |
| `s3://bucket/folder` | Compiles with the feature `s3`. The HTTP calls go through `reqwest`, which uses `fetch` on this target. |
| `file:///folder` | Not a storage. `object_store` has no local folder on `wasm32`, and `storage_from_url` gives `Error::Storage`. |

A storage of a server on this target must take a put with `PutMode::Create` and with `PutMode::Update`, and it must give a tag or a version for each file, because the vault writes a file only when the storage still holds the file that it read. The storage of the Worker, [[crates/kessl-server/src/cloudflare/storage.rs#R2Storage]], gives both puts with the conditions of R2: `etagDoesNotMatch: "*"` and `etagMatches`.

## What does not work yet

Two things stop at this target today: signed requests to the S3 API, and the code that runs on the machine of a person.

- **Signed requests to the S3 API.** `object_store` signs each request with a `CryptoProvider`. The two that it has are `aws-lc-rs` and `ring`, and neither is on for this target. Without one, `object_store` gives the error `NotSupported` when it signs. A server on this target must give a `CryptoProvider` to the S3 builder of `object_store`, and `storage_from_url` has no argument for it.
- **The crate `kessl-cli`, and the module `client` of `kessl-core`.** They run on the machine of a person. The module `client` builds only for Unix, so `kessl-core` leaves it out on this target, and nothing checks `kessl-cli` on this target.
