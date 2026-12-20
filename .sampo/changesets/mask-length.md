---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The recipe `mask` refuses a mask that makes more than 1024 characters, as the other recipes do.
