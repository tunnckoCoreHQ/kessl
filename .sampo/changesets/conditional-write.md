---
cargo/kessl-bridge: minor
cargo/kessl-client: minor
cargo/kessl-cli: minor
cargo/kessl-server: minor
cargo/kessl-settings: minor
cargo/kessl-vault: minor
cargo/kessl-worker: minor
---

Two servers on one storage lose no write: the vault writes an entry only when the stored file is still the one that it read, and the counter of a `hotp` entry never gives one code twice.
