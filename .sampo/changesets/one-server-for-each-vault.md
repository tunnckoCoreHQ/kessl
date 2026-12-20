---
cargo/kessl-cli: minor
cargo/kessl-core: minor
cargo/kessl-fido: minor
cargo/kessl-server: minor
---

A vault has one server: the commands `kessl server join`, `kessl server add-server`, and `kessl server copy` and the flag `--replace` of `kessl server recover` are gone, a delete removes the file of the entry, and `recover` and `rotate` print no recipient.
