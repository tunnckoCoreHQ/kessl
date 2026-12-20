---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The server refuses a new entry with an empty site with `400` and `bad_request`, as the CLI refuses one.
