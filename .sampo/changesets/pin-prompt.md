---
cargo/kessl-cli: minor
cargo/kessl-core: minor
cargo/kessl-fido: minor
cargo/kessl-server: minor
---

A locked server asks for the PIN with a pinentry program when a request needs an entry, and then it answers the same request. The flag `--pinentry` of `kessl-server run` picks the program.
