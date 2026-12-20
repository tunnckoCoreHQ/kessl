---
cargo/kessl-bridge: minor
cargo/kessl-client: minor
cargo/kessl-cli: minor
cargo/kessl-server: minor
cargo/kessl-settings: minor
cargo/kessl-vault: minor
cargo/kessl-worker: minor
---

A locked server asks for the PIN with a pinentry program when a request needs an entry, and then it answers the same request. The flag `--pinentry` of `kessl-server run` picks the program.
