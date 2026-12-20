---
cargo/kessl-cli: minor
cargo/kessl-core: minor
cargo/kessl-fido: minor
cargo/kessl-server: minor
cargo/kessl-worker: minor
---

The bridge is now the command `kessl bridge` of the binary `kessl`, and the binary `kessl-bridge` is gone, so a release has two binaries. `kessl-bridge pair <url>` is now `kessl bridge pair <url>`, and a bridge that paired before keeps its pairing. The NixOS service `kessl-bridge` runs `kessl bridge`.
