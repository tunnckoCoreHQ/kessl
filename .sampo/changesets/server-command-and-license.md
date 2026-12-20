---
cargo/kessl-cli: minor
cargo/kessl-core: minor
cargo/kessl-fido: minor
cargo/kessl-server: minor
---

The server is now the command `kessl server` of the binary `kessl`, and the binary `kessl-server` is gone, so `kessl-server run` is now `kessl server run`. Every crate is under the Apache License 2.0 but the new crate `kessl-fido`, which holds the code on soft-fido2 and is under the AGPL 3.0. The cargo features `server`, `passkey`, and `bridge` of the CLI are off by default, and the release binary has all three.
