---
cargo/kessl-bridge: patch
cargo/kessl-client: patch
cargo/kessl-cli: patch
cargo/kessl-server: patch
cargo/kessl-settings: patch
cargo/kessl-vault: patch
cargo/kessl-worker: patch
---

The server listens on a Unix socket that only its user can open, and on a TCP address only with `--listen`. The bridge and the client use that socket, and `--server` picks a TCP address.
