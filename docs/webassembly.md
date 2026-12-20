---
updated: 2026-12-20
---

# WebAssembly

> Last updated: 2026-12-20

This page says which crates compile for the target `wasm32-unknown-unknown` today, and which do not yet. The reason is a server on Cloudflare Workers later, where only the storage, the key protection, and the startup change. This page is not a design of that server. The rule is that no crate blocks it. The page [hosts.md](hosts.md) says what that server needs from Cloudflare Workers.

## What compiles

The crate `kessl-vault` compiles for `wasm32-unknown-unknown`, with and without the cargo feature `s3`. The job `wasm` in `.depot/workflows/ci.yml` runs these checks:

```sh
cargo check -p kessl-vault --target wasm32-unknown-unknown
cargo check -p kessl-vault --target wasm32-unknown-unknown --features s3
```

Two parts of `crates/kessl-vault/Cargo.toml` make it compile:

- On this target, `getrandom` has the feature `wasm_js`, so the random bytes come from the Web Crypto API.
- The feature `s3` turns on `aws-base` and `reqwest` of `object_store` on every target. A second entry of `object_store`, for every target that is not `wasm32`, adds the feature `aws`. That feature brings `aws-lc-rs`, which does not build for this target. On Linux, the feature `s3` gives the same features of `object_store` as `aws` alone.

The checks prove that the crate compiles. No test runs on this target.

## The storage on this target

| URL | On `wasm32-unknown-unknown` |
|-----|-----------------------------|
| `memory:///` | Compiles |
| `s3://bucket/folder` | Compiles with the feature `s3`. The HTTP calls go through `reqwest`, which uses `fetch` on this target. |
| `file:///folder` | Not a storage. `object_store` has no local folder on `wasm32`, and `storage_from_url` gives `Error::Storage`. |

## What does not work yet

- **Signed requests to the S3 API.** `object_store` signs each request with a `CryptoProvider`. The two that it has are `aws-lc-rs` and `ring`, and neither is on for this target. Without one, `object_store` gives the error `NotSupported` when it signs. A server on this target must give a `CryptoProvider` to the S3 builder of `object_store`, and `storage_from_url` has no argument for it.
- **The crate `kessl-server`.** `cargo check -p kessl-server --target wasm32-unknown-unknown` fails. The first error is in `mio`, which `tokio` needs for its feature `net`. The server asks for `net`, `rt-multi-thread`, and `signal` of `tokio`, and `axum` asks for `tokio` too. Only the binary needs these features. No other error is behind this one. The source of the library compiles for this target when the manifest leaves these features out. The page [hosts.md](hosts.md) gives that change, and it lists what compiles and still fails on Cloudflare Workers.
- **The clock of `object_store`.** The storage `memory:///` and the signing for the S3 API read the time with `chrono`. On this target `chrono` reads the clock of JavaScript only with its feature `wasmbind`, which `object_store` does not turn on. A build with the crate `worker` has that feature.
- **The crates `kessl-bridge` and `kessl-cli`.** They run on the machine of a person, and nothing checks them on this target.

## Changes Log

- 2026-12-20: First version.
- 2026-12-20: Said that the source of `kessl-server` compiles when the manifest leaves out the features of the binary, added the clock of `object_store`, and linked `hosts.md`.
