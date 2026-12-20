---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The server listens on a Unix socket that only its user can open, and on a TCP address only with `--listen`. The bridge and the client use that socket, and `--server` picks a TCP address.
