---
cargo/kessl-cli: minor
cargo/kessl-core: minor
cargo/kessl-fido: minor
cargo/kessl-server: minor
---

A command that writes the vault beside a running server loses no write: the vault writes an entry only when the stored file is still the one that it read, and the counter of a `hotp` entry never gives one code twice.
