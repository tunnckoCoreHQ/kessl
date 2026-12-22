---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

A command with a refused token gives the exit code `6` also when it sends a body. Before, it could report `not_reachable` with the exit code `7`.
