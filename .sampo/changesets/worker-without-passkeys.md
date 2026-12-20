---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

A Worker builds with no passkeys unless the user turns on the feature `passkey` in the build command of `wrangler.toml`, so a Worker without passkeys is under the Apache License 2.0.
