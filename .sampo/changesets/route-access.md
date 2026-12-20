---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The server gives `401` to every bearer but a `full` client for a path with an empty segment and for the method `HEAD`, which name no route.
