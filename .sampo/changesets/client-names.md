---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

A client name may not hold a bidirectional control or a line or paragraph separator, so `kessl clients` prints every name as it is, and a pairing code made at the end of time no longer crashes the server.
